using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;
using TSCutter.GUI.Models.TransportStream.Analysis;
using TSCutter.GUI.Models.TransportStream.Processing;
using TSCutter.GUI.Services.TransportStream.Analysis;
using TSCutter.GUI.Utils.Files;
using TSCutter.GUI.Utils.TransportStream.Packets;

namespace TSCutter.GUI.Services.TransportStream.Processing;

/// <summary>
/// 按原始 TS 包合并多个文件，支持严格字节匹配或忽略连续计数器的同源重叠匹配。
/// </summary>
internal sealed class TsBinaryMergeService
{
    private const int PacketSize = TsStreamAnalyzer.PacketSize;
    private const int RequiredSyncPackets = 5;
    private const int AnchorPacketCount = 32;
    private const int SignatureProbePacketCount = 256;
    private const int ContentProbeBytes = 1024 * 1024;
    private const int ScanPacketCount = 16_384;
    private const int CopyBufferBytes = 4 * 1024 * 1024;
    private const int AnchorBytes = AnchorPacketCount * PacketSize;
    private const int SignatureProbeBytes = SignatureProbePacketCount * PacketSize;
    private const int MappedMediaBufferPackets = 4_096;
    private const long TimestampWrap90k = 1L << 33;
    private const int RemappedPsiIntervalBytes = PacketSize * 5_600;
    private const int NullPacketPid = 0x1FFF;

    public async Task<TsBinaryMergeAnalysis> AnalyzeOverlapsAsync(
        IReadOnlyList<string> sourcePaths,
        long maximumSearchBytes,
        IProgress<TsBinaryMergeProgress>? progress = null,
        CancellationToken cancellationToken = default,
        TsBinaryMergeMode mode = TsBinaryMergeMode.ExactOverlap)
    {
        if (sourcePaths.Count < 2)
            throw new TsBinaryMergeException(TsBinaryMergeErrorCode.TooFewSources);
        if (mode is not (TsBinaryMergeMode.ExactOverlap or TsBinaryMergeMode.ContentOverlap))
            throw new ArgumentOutOfRangeException(nameof(mode));

        var snapshots = new List<TsBinaryMergeSourceSnapshot>(sourcePaths.Count);
        for (var index = 0; index < sourcePaths.Count; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var snapshot = await ValidateSourceAsync(sourcePaths[index], cancellationToken)
                .ConfigureAwait(false);
            snapshots.Add(snapshot);
            progress?.Report(new TsBinaryMergeProgress(
                TsBinaryMergeProgressPhase.Validating,
                index,
                sourcePaths.Count,
                0,
                0,
                0,
                (index + 1) * 5.0 / sourcePaths.Count));
        }

        maximumSearchBytes = AlignDown(Math.Max(AnchorBytes, maximumSearchBytes));
        var joins = new List<TsBinaryMergeJoinAnalysis>(sourcePaths.Count - 1);
        var progressState = new AnalysisProgressState(progress, sourcePaths.Count);
        var previousSourceIndex = 0;
        long estimatedOutputBytes = snapshots[0].FileSize;
        var hasUnmatchedJoins = false;
        var catalogCache = new Dictionary<string, TsBinaryMergeCatalog?>(
            OperatingSystem.IsLinux() ? StringComparer.Ordinal : StringComparer.OrdinalIgnoreCase);

        async ValueTask<TsBinaryMergeCatalog?> GetCatalogAsync(string path)
        {
            if (catalogCache.TryGetValue(path, out var cached))
                return cached;
            var catalog = await TsBinaryMergePidMapping.ReadCatalogAsync(path, cancellationToken)
                .ConfigureAwait(false);
            catalogCache[path] = catalog;
            return catalog;
        }

        for (var sourceIndex = 1; sourceIndex < snapshots.Count; sourceIndex++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var previous = snapshots[previousSourceIndex];
            var current = snapshots[sourceIndex];
            long overlapBytes;
            IReadOnlyDictionary<int, int>? sourcePidMap = null;
            long pcrCorrection90k = 0;
            long ptsCorrection90k = 0;

            if (mode == TsBinaryMergeMode.ContentOverlap)
            {
                // 先看节目表：如果两侧媒体 PID 分配不同，逐字节模式不可能匹配，
                // 直接走 ES 级映射可以避免在错误的搜索方向上白读整个尾部。
                var previousCatalog = await GetCatalogAsync(previous.FilePath).ConfigureAwait(false);
                var currentCatalog = await GetCatalogAsync(current.FilePath).ConfigureAwait(false);
                var pidMap = previousCatalog is not null && currentCatalog is not null
                    ? TsBinaryMergePidMapping.BuildMap(previousCatalog, currentCatalog)
                    : null;
                var layoutDiffers = pidMap is not null &&
                                    pidMap.Any(item => item.Key != item.Value);
                overlapBytes = 0;

                if (layoutDiffers)
                {
                    var mapped = await FindPidMappedContentOverlapAsync(
                        previous, current, maximumSearchBytes, sourceIndex, progressState,
                        previousCatalog!, currentCatalog!, cancellationToken).ConfigureAwait(false);
                    if (mapped is { } match)
                    {
                        overlapBytes = match.AppendOffset;
                        sourcePidMap = match.SourcePidMap;
                        pcrCorrection90k = match.PcrCorrection90k;
                        ptsCorrection90k = match.PtsCorrection90k;
                    }
                }
                else
                {
                    overlapBytes = await FindContentOverlapAsync(previous, current, maximumSearchBytes,
                        sourceIndex, progressState, cancellationToken).ConfigureAwait(false);
                    if (overlapBytes == 0 && pidMap is not null)
                    {
                        // PID 相同但空包、PSI 或适配字段不同，逐字节模式会失配；
                        // 再用同一份映射做 ES 级回退。
                        var mapped = await FindPidMappedContentOverlapAsync(
                            previous, current, maximumSearchBytes, sourceIndex, progressState,
                            previousCatalog!, currentCatalog!, cancellationToken).ConfigureAwait(false);
                        if (mapped is { } match)
                        {
                            overlapBytes = match.AppendOffset;
                            sourcePidMap = match.SourcePidMap;
                            pcrCorrection90k = match.PcrCorrection90k;
                            ptsCorrection90k = match.PtsCorrection90k;
                        }
                    }
                }
            }
            else
            {
                overlapBytes = await FindOverlapAsync(previous, current, maximumSearchBytes,
                    sourceIndex, progressState, cancellationToken).ConfigureAwait(false);
            }

            var hasReliableOverlap = overlapBytes >= AnchorBytes;
            var fullyContained = hasReliableOverlap && overlapBytes == current.FileSize;
            var join = new TsBinaryMergeJoinAnalysis
            {
                SourceIndex = sourceIndex,
                PreviousSourceIndex = previousSourceIndex,
                OverlapBytes = overlapBytes,
                AppendOffset = hasReliableOverlap ? overlapBytes : 0,
                HasReliableOverlap = hasReliableOverlap,
                IsFullyContained = fullyContained,
                SourcePidMap = sourcePidMap,
                PcrCorrection90k = pcrCorrection90k,
                PtsCorrection90k = ptsCorrection90k
            };
            joins.Add(join);
            estimatedOutputBytes += current.FileSize - join.AppendOffset;
            hasUnmatchedJoins |= !hasReliableOverlap;

            // 当前文件被前一有效文件完全覆盖时，不让它取代后续接缝的匹配基准。
            if (!fullyContained)
                previousSourceIndex = sourceIndex;

            progressState.ReportCompleted(sourceIndex, join);
        }

        foreach (var snapshot in snapshots)
            EnsureSourceUnchanged(snapshot);

        IReadOnlyList<TsBinaryMergePsiSection>? outputPsiSections = null;
        if (joins.Any(join => join.RequiresPidRemap))
        {
            var firstCatalog = await GetCatalogAsync(snapshots[0].FilePath).ConfigureAwait(false);
            if (firstCatalog is not null)
                outputPsiSections = BuildOutputPsiSections(firstCatalog);
        }

        return new TsBinaryMergeAnalysis
        {
            Mode = mode,
            Sources = snapshots,
            Joins = joins,
            EstimatedOutputBytes = estimatedOutputBytes,
            HasUnmatchedJoins = hasUnmatchedJoins,
            OutputPsiSections = outputPsiSections
        };
    }

    private static IReadOnlyList<TsBinaryMergePsiSection>? BuildOutputPsiSections(
        TsBinaryMergeCatalog catalog)
    {
        if (catalog.Programs.Count == 0 ||
            catalog.Programs.Any(program =>
                program.PmtPid is < 0 or >= NullPacketPid ||
                program.PcrPid is < 0 or >= NullPacketPid ||
                program.Tracks.Any(track => track.Pid is < 0 or >= NullPacketPid)))
            return null;
        try
        {
            var sections = new List<TsBinaryMergePsiSection>(catalog.Programs.Count + 1)
            {
                new(0, TsPsiSectionBuilder.BuildPat(
                    catalog.TransportStreamId,
                    (byte)((catalog.PatVersion + 1) & 0x1F),
                    catalog.Programs
                        .Select(program => new TsPsiSectionBuilder.PatProgram(
                            program.ProgramNumber, program.PmtPid))
                        .ToArray()))
            };
            foreach (var program in catalog.Programs)
            {
                var pmt = TsPsiSectionBuilder.BuildPmt(
                    program.ProgramNumber,
                    (byte)((program.PmtVersion + 1) & 0x1F),
                    program.PcrPid,
                    program.ProgramDescriptors,
                    program.Tracks
                        .Select(track => new TsPsiSectionBuilder.PmtStream(
                            track.Pid,
                            new TsStreamDefinition
                            {
                                StreamType = track.StreamType,
                                Descriptors = track.Descriptors
                            }))
                        .ToArray());
                sections.Add(new TsBinaryMergePsiSection(program.PmtPid, pmt));
            }
            return sections;
        }
        catch (TsFilterException)
        {
            // 节目表过大等无法重建的情况不阻止媒体合并，后续文件自己的 PSI 仍会被丢弃。
            return null;
        }
    }

    public async Task<TsBinaryMergeResult> MergeAsync(
        IReadOnlyList<string> sourcePaths,
        string outputPath,
        TsBinaryMergeAnalysis? analysis,
        bool appendUnmatchedSources,
        IProgress<TsBinaryMergeProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        if (sourcePaths.Count < 2)
            throw new TsBinaryMergeException(TsBinaryMergeErrorCode.TooFewSources);

        var fullOutputPath = Path.GetFullPath(outputPath);
        MediaFileAccess.Current.DemandOutput(fullOutputPath);
        var fullSourcePaths = sourcePaths.Select(Path.GetFullPath).ToArray();
        if (fullSourcePaths.Any(path => PathsEqual(path, fullOutputPath)))
            throw new TsBinaryMergeException(TsBinaryMergeErrorCode.OutputMatchesSource);

        // 包结构探测会逐个打开源文件；大量分片时必须先让出界面线程。
        var snapshots = await Task.Run(() => SnapshotSources(fullSourcePaths, progress, cancellationToken),
            cancellationToken).ConfigureAwait(false);
        if (analysis is not null)
        {
            ValidateAnalysis(analysis, snapshots);
            if (analysis.HasUnmatchedJoins && !appendUnmatchedSources)
                throw new TsBinaryMergeException(TsBinaryMergeErrorCode.UnmatchedJoin);
        }

        var appendOffsets = new long[sourcePaths.Count];
        var pidMaps = new Dictionary<int, int>?[sourcePaths.Count];
        var pcrCorrections = new long[sourcePaths.Count];
        var ptsCorrections = new long[sourcePaths.Count];
        if (analysis is not null)
        {
            var joinsBySource = analysis.Joins.ToDictionary(join => join.SourceIndex);
            foreach (var join in analysis.Joins)
                appendOffsets[join.SourceIndex] = join.HasReliableOverlap ? join.AppendOffset : 0;

            // 按源顺序解析映射。逐字节重叠不携带 PID 映射信息，但它证明当前
            // 文件仍使用前一文件的原始 PID 布局；当前一文件已被重映射时，后面的
            // 文件必须继承同一份映射，否则输出会重新混入旧节目表。
            for (var sourceIndex = 1; sourceIndex < snapshots.Count; sourceIndex++)
            {
                if (!joinsBySource.TryGetValue(sourceIndex, out var join) ||
                    !join.HasReliableOverlap)
                    continue;

                var previousIndex = join.PreviousSourceIndex;
                var previousMap = previousIndex >= 0 && previousIndex < pidMaps.Length
                    ? pidMaps[previousIndex]
                    : null;
                var previousPcrCorrection = previousIndex > 0 &&
                                            previousIndex < pcrCorrections.Length
                    ? pcrCorrections[previousIndex]
                    : 0;
                var previousPtsCorrection = previousIndex > 0 &&
                                            previousIndex < ptsCorrections.Length
                    ? ptsCorrections[previousIndex]
                    : 0;

                if (join.SourcePidMap is { Count: > 0 } sourceMap)
                {
                    var composed = new Dictionary<int, int>(sourceMap);
                    if (previousMap is not null)
                    {
                        // 当前文件先映射到前一文件，再映射到输出布局。
                        var chained = new Dictionary<int, int>(composed.Count);
                        foreach (var (sourcePid, previousPid) in composed)
                        {
                            if (previousMap.TryGetValue(previousPid, out var outputPid))
                                chained[sourcePid] = outputPid;
                        }
                        composed = chained;
                    }
                    if (composed.Count == 0)
                        continue;
                    pidMaps[sourceIndex] = composed;
                    pcrCorrections[sourceIndex] =
                        join.PcrCorrection90k + previousPcrCorrection;
                    ptsCorrections[sourceIndex] =
                        join.PtsCorrection90k + previousPtsCorrection;
                }
                else if (previousMap is not null)
                {
                    pidMaps[sourceIndex] = new Dictionary<int, int>(previousMap);
                    pcrCorrections[sourceIndex] = previousPcrCorrection;
                    ptsCorrections[sourceIndex] = previousPtsCorrection;
                }
            }

            // 一旦某个接缝把 PID 重映射到首个文件的布局，之后所有可靠接缝都必须
            // 能落到同一布局；否则输出会重新混入旧节目的 PID 和 PSI。
            var firstRemapIndex = analysis.Joins
                .Where(join => join.RequiresPidRemap && !join.IsFullyContained)
                .Select(join => join.SourceIndex)
                .DefaultIfEmpty(int.MaxValue)
                .Min();
            if (firstRemapIndex != int.MaxValue)
            {
                for (var sourceIndex = firstRemapIndex;
                     sourceIndex < snapshots.Count;
                     sourceIndex++)
                {
                    if (!joinsBySource.TryGetValue(sourceIndex, out var join) ||
                        !join.HasReliableOverlap ||
                        join.IsFullyContained)
                        continue;
                    if (pidMaps[sourceIndex] is null)
                        throw new TsBinaryMergeException(
                            TsBinaryMergeErrorCode.PidRemapIncomplete);
                }
            }
        }

        var totalBytes = snapshots
            .Select((source, index) => source.FileSize - appendOffsets[index])
            .Sum();
        var removedOverlapBytes = appendOffsets.Sum();
        var unmatchedJoinCount = analysis?.Joins.Count(item => !item.HasReliableOverlap) ?? 0;
        var stopwatch = Stopwatch.StartNew();
        var temporaryPath = BuildTemporaryPath(fullOutputPath);
        var buffer = ArrayPool<byte>.Shared.Rent(CopyBufferBytes);
        var continuity = analysis is not null &&
                         (analysis.Mode == TsBinaryMergeMode.ContentOverlap ||
                          analysis.Joins.Any(join => join.RequiresPidRemap))
            ? new ContinuityRewriter()
            : null;
        var outputPsiTables = analysis?.OutputPsiSections?
            .Select(section => (section.Pid, section.Data))
            .ToArray();
        var psiContinuity = new int[0x2000];
        long processedBytes = 0;
        long writtenBytes = 0;
        var lastProgressTimestamp = Stopwatch.GetTimestamp();

        try
        {
            var outputDirectory = Path.GetDirectoryName(fullOutputPath);
            if (string.IsNullOrWhiteSpace(outputDirectory) || !Directory.Exists(outputDirectory))
                throw new DirectoryNotFoundException(outputDirectory);

            cancellationToken.ThrowIfCancellationRequested();
            MediaFileAccess.Current.BeginMediaOutput(fullOutputPath, fullSourcePaths);

            await using (var output = new FileStream(
                             temporaryPath,
                             FileMode.CreateNew,
                             FileAccess.Write,
                             FileShare.None,
                             buffer.Length,
                             FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                async Task WriteOutputPsiAsync()
                {
                    if (outputPsiTables is not { Length: > 0 } || continuity is null)
                        return;
                    // 后续文件自己的 PAT/PMT 会随 PID 重映射一起丢弃；周期性写入
                    // 以首个文件节目结构重建的节目表，避免长文件后段无法重新解析。
                    var packets = TsProgramTablePacketizer.Create(
                        outputPsiTables,
                        TsPacketLayout.FromPacketOffset(PacketSize, 0),
                        0,
                        psiContinuity);
                    continuity.Rewrite(packets);
                    await output.WriteAsync(packets, cancellationToken).ConfigureAwait(false);
                    writtenBytes += packets.Length;
                }

                for (var sourceIndex = 0; sourceIndex < snapshots.Count; sourceIndex++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var snapshot = snapshots[sourceIndex];
                    await using var source = MediaFileUtil.OpenRead(
                        snapshot.FilePath,
                        buffer.Length,
                        FileOptions.Asynchronous | FileOptions.SequentialScan);
                    await ValidateOpenStreamAsync(source, snapshot.FilePath, cancellationToken)
                        .ConfigureAwait(false);

                    var startOffset = appendOffsets[sourceIndex];
                    var pidMap = pidMaps[sourceIndex];
                    var pcrCorrection = pcrCorrections[sourceIndex];
                    var ptsCorrection = ptsCorrections[sourceIndex];
                    continuity?.BeginSource();
                    source.Position = startOffset;
                    var remaining = snapshot.FileSize - startOffset;

                    if (pidMap is null)
                    {
                        while (remaining > 0)
                        {
                            cancellationToken.ThrowIfCancellationRequested();
                            var requested = (int)Math.Min(buffer.Length, remaining);
                            int bytesRead;
                            if (continuity is null)
                            {
                                bytesRead = await source.ReadAsync(
                                    buffer.AsMemory(0, requested), cancellationToken).ConfigureAwait(false);
                            }
                            else
                            {
                                requested = (int)AlignDown(requested);
                                await source.ReadExactlyAsync(
                                    buffer.AsMemory(0, requested), cancellationToken).ConfigureAwait(false);
                                bytesRead = requested;
                            }
                            if (bytesRead <= 0)
                                throw new TsBinaryMergeException(
                                    TsBinaryMergeErrorCode.SourceChanged,
                                    snapshot.FilePath);

                            continuity?.Rewrite(buffer.AsSpan(0, bytesRead));
                            await output.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken)
                                .ConfigureAwait(false);
                            writtenBytes += bytesRead;
                            processedBytes += bytesRead;
                            remaining -= bytesRead;

                            ReportWritingProgress(sourceIndex);
                        }
                    }
                    else
                    {
                        var filtered = ArrayPool<byte>.Shared.Rent(CopyBufferBytes);
                        var bytesSincePsi = 0;
                        try
                        {
                            if (remaining > 0)
                                await WriteOutputPsiAsync();
                            while (remaining > 0)
                            {
                                cancellationToken.ThrowIfCancellationRequested();
                                var requested = (int)AlignDown(Math.Min(buffer.Length, remaining));
                                if (requested <= 0)
                                    break;
                                await source.ReadExactlyAsync(
                                    buffer.AsMemory(0, requested), cancellationToken).ConfigureAwait(false);

                                var kept = 0;
                                for (var packetOffset = 0; packetOffset < requested; packetOffset += PacketSize)
                                {
                                    var packet = buffer.AsSpan(packetOffset, PacketSize);
                                    if (!TsPacketParser.TryParse(packet, out var info))
                                        throw new TsBinaryMergeException(
                                            TsBinaryMergeErrorCode.InvalidPacketStructure,
                                            snapshot.FilePath);

                                    if (info.Pid == NullPacketPid)
                                    {
                                        packet.CopyTo(filtered.AsSpan(kept, PacketSize));
                                        kept += PacketSize;
                                        continue;
                                    }
                                    if (!pidMap.TryGetValue(info.Pid, out var targetPid))
                                        continue;

                                    var rewritten = filtered.AsSpan(kept, PacketSize);
                                    packet.CopyTo(rewritten);
                                    rewritten[1] = (byte)((rewritten[1] & 0xE0) | (targetPid >> 8));
                                    rewritten[2] = (byte)targetPid;
                                    // PES 时间戳与 PCR 都只在附加文件尾部生效，接缝后的
                                    // 时间轴因此与前一文件保持连续。
                                    if (ptsCorrection != 0 && info.PayloadStart)
                                        TsTimestampFieldCodec.RewritePesTimestamps(rewritten, ptsCorrection);
                                    if (pcrCorrection != 0 && info.HasPcr)
                                        TsTimestampFieldCodec.RewritePcr(rewritten, pcrCorrection);
                                    kept += PacketSize;
                                }

                                if (kept > 0)
                                {
                                    continuity?.Rewrite(filtered.AsSpan(0, kept));
                                    // 按包边界切片写出，并在每片之间插入节目表；直接写整块
                                    // 会让 PSI 只在 4MB 读缓冲边界出现，间隔过长。
                                    var writeOffset = 0;
                                    while (writeOffset < kept)
                                    {
                                        var slice = Math.Min(
                                            kept - writeOffset,
                                            RemappedPsiIntervalBytes - bytesSincePsi);
                                        slice -= slice % PacketSize;
                                        if (slice <= 0)
                                            slice = kept - writeOffset;
                                        await output.WriteAsync(
                                            filtered.AsMemory(writeOffset, slice), cancellationToken)
                                            .ConfigureAwait(false);
                                        writtenBytes += slice;
                                        bytesSincePsi += slice;
                                        writeOffset += slice;
                                        if (bytesSincePsi >= RemappedPsiIntervalBytes)
                                        {
                                            await WriteOutputPsiAsync();
                                            bytesSincePsi = 0;
                                        }
                                    }
                                }

                                processedBytes += requested;
                                remaining -= requested;
                                ReportWritingProgress(sourceIndex);
                            }
                        }
                        finally
                        {
                            ArrayPool<byte>.Shared.Return(filtered);
                        }
                    }

                    EnsureSourceUnchanged(snapshot);

                    void ReportWritingProgress(int currentSourceIndex)
                    {
                        var now = Stopwatch.GetTimestamp();
                        if (Stopwatch.GetElapsedTime(lastProgressTimestamp, now) < TimeSpan.FromMilliseconds(100) &&
                            processedBytes < totalBytes)
                            return;
                        lastProgressTimestamp = now;
                        progress?.Report(new TsBinaryMergeProgress(
                            TsBinaryMergeProgressPhase.Writing,
                            currentSourceIndex,
                            snapshots.Count,
                            processedBytes,
                            totalBytes,
                            processedBytes / Math.Max(0.001, stopwatch.Elapsed.TotalSeconds),
                            totalBytes > 0 ? processedBytes * 100.0 / totalBytes : 100));
                    }
                }

                await output.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            MediaFileAccess.Current.PublishOutput(temporaryPath, fullOutputPath, overwrite: false);
            progress?.Report(new TsBinaryMergeProgress(
                TsBinaryMergeProgressPhase.Writing,
                snapshots.Count - 1,
                snapshots.Count,
                totalBytes,
                totalBytes,
                totalBytes / Math.Max(0.001, stopwatch.Elapsed.TotalSeconds),
                100));
            return new TsBinaryMergeResult
            {
                OutputPath = fullOutputPath,
                OutputBytes = writtenBytes,
                SourceCount = snapshots.Count,
                RemovedOverlapBytes = removedOverlapBytes,
                UnmatchedJoinCount = unmatchedJoinCount,
                Elapsed = stopwatch.Elapsed
            };
        }
        catch
        {
            TryDelete(temporaryPath);
            throw;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static async Task<long> FindOverlapAsync(
        TsBinaryMergeSourceSnapshot previous,
        TsBinaryMergeSourceSnapshot current,
        long maximumSearchBytes,
        int sourceIndex,
        AnalysisProgressState progress,
        CancellationToken cancellationToken)
    {
        var searchBytes = AlignDown(Math.Min(
            maximumSearchBytes,
            Math.Min(previous.FileSize, current.FileSize)));
        if (searchBytes < AnchorBytes)
            return 0;

        var anchorBuffer = ArrayPool<byte>.Shared.Rent(SignatureProbeBytes);
        var scanBuffer = ArrayPool<byte>.Shared.Rent(ScanPacketCount * PacketSize);
        var compareBuffer = ArrayPool<byte>.Shared.Rent(AnchorBytes);
        try
        {
            await using var previousStream = MediaFileUtil.OpenRead(
                previous.FilePath,
                scanBuffer.Length,
                FileOptions.Asynchronous | FileOptions.RandomAccess);
            await using var currentStream = MediaFileUtil.OpenRead(
                current.FilePath,
                scanBuffer.Length,
                FileOptions.Asynchronous | FileOptions.RandomAccess);

            var signatureProbeBytes = (int)Math.Min(current.FileSize, SignatureProbeBytes);
            signatureProbeBytes -= signatureProbeBytes % PacketSize;
            await ReadExactlyAtAsync(
                currentStream.SafeFileHandle,
                anchorBuffer.AsMemory(0, signatureProbeBytes),
                0,
                cancellationToken).ConfigureAwait(false);
            progress.AddBytes(signatureProbeBytes);
            var signaturePacketIndex = FindBestSignaturePacket(
                anchorBuffer.AsSpan(0, signatureProbeBytes),
                signatureProbeBytes / PacketSize);
            var signature = CreateSignature(anchorBuffer.AsSpan(
                signaturePacketIndex * PacketSize,
                PacketSize));

            var candidateLower = Math.Max(
                previous.FileSize - searchBytes,
                previous.FileSize - current.FileSize);
            candidateLower = AlignUp(candidateLower);
            var minimumMatchBytes = Math.Max(
                AnchorBytes,
                (signaturePacketIndex + 1L) * PacketSize);
            var candidateUpper = previous.FileSize - minimumMatchBytes;
            if (candidateLower > candidateUpper)
                return 0;

            var scanPosition = candidateLower + signaturePacketIndex * PacketSize;
            var scanEnd = candidateUpper + signaturePacketIndex * PacketSize;
            previousStream.Position = scanPosition;
            while (scanPosition <= scanEnd)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var requested = (int)Math.Min(
                    scanBuffer.Length,
                    scanEnd - scanPosition + PacketSize);
                requested -= requested % PacketSize;
                await previousStream.ReadExactlyAsync(
                    scanBuffer.AsMemory(0, requested), cancellationToken).ConfigureAwait(false);
                progress.AddBytes(requested);

                for (var offset = 0; offset < requested; offset += PacketSize)
                {
                    if (!signature.Equals(CreateSignature(
                            scanBuffer.AsSpan(offset, PacketSize))))
                        continue;

                    var selectedPacketPosition = scanPosition + offset;
                    var candidateStart = selectedPacketPosition -
                                         signaturePacketIndex * PacketSize;
                    await ReadExactlyAtAsync(
                        previousStream.SafeFileHandle,
                        compareBuffer.AsMemory(0, AnchorBytes),
                        candidateStart,
                        cancellationToken).ConfigureAwait(false);
                    progress.AddBytes(AnchorBytes);
                    if (!anchorBuffer.AsSpan(0, AnchorBytes)
                            .SequenceEqual(compareBuffer.AsSpan(0, AnchorBytes)))
                        continue;

                    var overlapBytes = previous.FileSize - candidateStart;
                    var verified = await VerifyOverlapAsync(
                        previousStream.SafeFileHandle,
                        currentStream.SafeFileHandle,
                        candidateStart,
                        overlapBytes,
                        sourceIndex,
                        progress,
                        cancellationToken).ConfigureAwait(false);
                    if (verified)
                        return overlapBytes;
                }

                scanPosition += requested;
                progress.ReportSearch(sourceIndex, scanPosition -
                    (candidateLower + signaturePacketIndex * PacketSize),
                    scanEnd - (candidateLower + signaturePacketIndex * PacketSize) + PacketSize);
            }
            return 0;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(anchorBuffer);
            ArrayPool<byte>.Shared.Return(scanBuffer);
            ArrayPool<byte>.Shared.Return(compareBuffer);
        }
    }

    private static async Task<long> FindContentOverlapAsync(
        TsBinaryMergeSourceSnapshot previous,
        TsBinaryMergeSourceSnapshot current,
        long maximumSearchBytes,
        int sourceIndex,
        AnalysisProgressState progress,
        CancellationToken cancellationToken)
    {
        // A recorder may insert its own packets near the beginning of a file.
        // Start beyond that region, then fall back to the beginning for short overlaps.
        foreach (var probeBytes in new[] { ContentProbeBytes, ContentProbeBytes * 4, 0 })
        {
            var probeOffset = AlignDown(probeBytes);
            if (current.FileSize - probeOffset < AnchorBytes)
                continue;
            var overlap = await FindContentOverlapAtOffsetAsync(
                previous, current, maximumSearchBytes, probeOffset,
                sourceIndex, progress, cancellationToken).ConfigureAwait(false);
            if (overlap > 0)
                return overlap;
        }
        return 0;
    }

    private static async Task<long> FindContentOverlapAtOffsetAsync(
        TsBinaryMergeSourceSnapshot previous,
        TsBinaryMergeSourceSnapshot current,
        long maximumSearchBytes,
        long probeOffset,
        int sourceIndex,
        AnalysisProgressState progress,
        CancellationToken cancellationToken)
    {
        var searchBytes = AlignDown(Math.Min(maximumSearchBytes, previous.FileSize));
        if (searchBytes < AnchorBytes || current.FileSize - probeOffset < AnchorBytes)
            return 0;

        var anchorBuffer = ArrayPool<byte>.Shared.Rent(AnchorBytes);
        var scanBuffer = ArrayPool<byte>.Shared.Rent(ScanPacketCount * PacketSize);
        var compareBuffer = ArrayPool<byte>.Shared.Rent(AnchorBytes);
        try
        {
            await using var previousStream = MediaFileUtil.OpenRead(
                previous.FilePath,
                scanBuffer.Length, FileOptions.Asynchronous | FileOptions.RandomAccess);
            await using var currentStream = MediaFileUtil.OpenRead(
                current.FilePath,
                scanBuffer.Length, FileOptions.Asynchronous | FileOptions.RandomAccess);
            await ReadExactlyAtAsync(currentStream.SafeFileHandle,
                anchorBuffer.AsMemory(0, AnchorBytes), probeOffset, cancellationToken)
                .ConfigureAwait(false);
            progress.AddBytes(AnchorBytes);
            var signatureIndex = FindBestSignaturePacket(anchorBuffer, AnchorPacketCount);
            var signature = CreateSignature(anchorBuffer.AsSpan(
                signatureIndex * PacketSize, PacketSize));

            var candidateLower = AlignUp(Math.Max(previous.FileSize - searchBytes, probeOffset));
            var candidateUpper = AlignDown(previous.FileSize - AnchorBytes);
            if (candidateLower > candidateUpper)
                return 0;

            var scanPosition = candidateLower + signatureIndex * PacketSize;
            var scanEnd = candidateUpper + signatureIndex * PacketSize;
            previousStream.Position = scanPosition;
            while (scanPosition <= scanEnd)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var requested = (int)AlignDown(Math.Min(
                    scanBuffer.Length, scanEnd - scanPosition + PacketSize));
                await previousStream.ReadExactlyAsync(
                    scanBuffer.AsMemory(0, requested), cancellationToken).ConfigureAwait(false);
                progress.AddBytes(requested);

                for (var offset = 0; offset < requested; offset += PacketSize)
                {
                    if (!signature.Equals(CreateSignature(scanBuffer.AsSpan(offset, PacketSize))))
                        continue;
                    var candidateStart = scanPosition + offset - signatureIndex * PacketSize;
                    await ReadExactlyAtAsync(previousStream.SafeFileHandle,
                        compareBuffer.AsMemory(0, AnchorBytes), candidateStart,
                        cancellationToken).ConfigureAwait(false);
                    progress.AddBytes(AnchorBytes);
                    if (!PacketsMatchIgnoringContinuity(
                            anchorBuffer.AsSpan(0, AnchorBytes),
                            compareBuffer.AsSpan(0, AnchorBytes)))
                        continue;

                    var sourceShift = candidateStart - probeOffset;
                    var appendOffset = Math.Min(current.FileSize, previous.FileSize - sourceShift);
                    var verifiedBytes = Math.Min(previous.FileSize - candidateStart,
                        current.FileSize - probeOffset);
                    if (appendOffset < AnchorBytes || verifiedBytes < AnchorBytes)
                        continue;
                    if (await VerifyContentOverlapAsync(previousStream.SafeFileHandle,
                            currentStream.SafeFileHandle, candidateStart, probeOffset,
                            verifiedBytes, sourceIndex, progress, cancellationToken)
                        .ConfigureAwait(false))
                        return appendOffset;
                }

                scanPosition += requested;
                progress.ReportSearch(sourceIndex,
                    scanPosition - candidateLower - signatureIndex * PacketSize,
                    scanEnd - candidateLower - signatureIndex * PacketSize + PacketSize);
            }
            return 0;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(anchorBuffer);
            ArrayPool<byte>.Shared.Return(scanBuffer);
            ArrayPool<byte>.Shared.Return(compareBuffer);
        }
    }

    private readonly record struct ContentOverlapMatch(
        long AppendOffset,
        IReadOnlyDictionary<int, int> SourcePidMap,
        long PcrCorrection90k,
        long PtsCorrection90k);

    private readonly record struct PidMappedVerification(
        long AppendOffset,
        long PcrCorrection90k,
        long PtsCorrection90k);

    private readonly record struct MappedAnchor(
        long Offset,
        int Length,
        ulong Hash,
        int Score);

    private readonly record struct MappedMediaPacket(
        long Offset,
        int Pid,
        bool PayloadStart,
        bool TransportError,
        int ScramblingControl,
        ReadOnlyMemory<byte> Es,
        ulong EsHash,
        long? Pts,
        long? Dts,
        long? Pcr)
    {
        public int EsLength => Es.Length;
    }

    private static async Task<ContentOverlapMatch?> FindPidMappedContentOverlapAsync(
        TsBinaryMergeSourceSnapshot previous,
        TsBinaryMergeSourceSnapshot current,
        long maximumSearchBytes,
        int sourceIndex,
        AnalysisProgressState progress,
        TsBinaryMergeCatalog previousCatalog,
        TsBinaryMergeCatalog currentCatalog,
        CancellationToken cancellationToken)
    {
        var pidMap = TsBinaryMergePidMapping.BuildMap(previousCatalog, currentCatalog);
        if (pidMap is null || pidMap.Count == 0)
            return null;

        var searchBytes = AlignDown(Math.Min(maximumSearchBytes, previous.FileSize));
        if (searchBytes < AnchorBytes)
            return null;

        await using var previousStream = MediaFileUtil.OpenRead(
            previous.FilePath,
            ScanPacketCount * PacketSize,
            FileOptions.Asynchronous | FileOptions.RandomAccess);
        await using var currentStream = MediaFileUtil.OpenRead(
            current.FilePath,
            ScanPacketCount * PacketSize,
            FileOptions.Asynchronous | FileOptions.RandomAccess);

        // 与逐字节模式保持相同的探测位置：先跳过录制程序可能插入的文件头，
        // 短重叠时再退回文件开头。
        foreach (var probeBytes in new[] { ContentProbeBytes, ContentProbeBytes * 4, 0 })
        {
            var probeOffset = AlignDown(probeBytes);
            if (current.FileSize - probeOffset < AnchorBytes)
                continue;
            var match = await FindPidMappedContentOverlapAtOffsetAsync(
                previous, current, maximumSearchBytes, probeOffset, sourceIndex, progress,
                pidMap, previousStream.SafeFileHandle, currentStream.SafeFileHandle,
                cancellationToken).ConfigureAwait(false);
            if (match is not null)
                return match;
        }
        return null;
    }

    private static async Task<ContentOverlapMatch?> FindPidMappedContentOverlapAtOffsetAsync(
        TsBinaryMergeSourceSnapshot previous,
        TsBinaryMergeSourceSnapshot current,
        long maximumSearchBytes,
        long probeOffset,
        int sourceIndex,
        AnalysisProgressState progress,
        IReadOnlyDictionary<int, int> pidMap,
        SafeFileHandle previousHandle,
        SafeFileHandle currentHandle,
        CancellationToken cancellationToken)
    {
        var searchBytes = AlignDown(Math.Min(maximumSearchBytes, previous.FileSize));
        if (searchBytes < AnchorBytes || current.FileSize - probeOffset < AnchorBytes)
            return null;

        var targetPids = pidMap.Values.ToHashSet();
        var sourcePids = pidMap.Keys.ToHashSet();
        var probePacketCount = (int)Math.Min(
            SignatureProbePacketCount,
            (current.FileSize - probeOffset) / PacketSize);
        if (probePacketCount <= 0)
            return null;

        var probeLength = probePacketCount * PacketSize;
        var probeBuffer = ArrayPool<byte>.Shared.Rent(probeLength);
        MappedAnchor? anchor = null;
        try
        {
            await ReadExactlyAtAsync(
                currentHandle,
                probeBuffer.AsMemory(0, probeLength),
                probeOffset,
                cancellationToken).ConfigureAwait(false);
            progress.AddBytes(probeLength);

            for (var index = 0; index < probePacketCount; index++)
            {
                var packet = probeBuffer.AsSpan(index * PacketSize, PacketSize);
                if (!TsPacketParser.TryParse(packet, out var info) ||
                    info.TransportError || info.ScramblingControl != 0 ||
                    !sourcePids.Contains(info.Pid) ||
                    !TryGetElementaryPayloadRange(packet, info, out var esOffset, out var esLength))
                    continue;

                var score = esLength + (info.PayloadStart ? 0 : 10_000);
                if (anchor is not null && score <= anchor.Value.Score)
                    continue;
                anchor = new MappedAnchor(
                    probeOffset + index * PacketSize,
                    esLength,
                    ComputePayloadHash(packet.Slice(esOffset, esLength)),
                    score);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(probeBuffer);
        }

        if (anchor is null)
            return null;

        var candidateLower = AlignUp(Math.Max(previous.FileSize - searchBytes, 0));
        if (candidateLower > previous.FileSize - AnchorBytes)
            return null;

        using var scanReader = new MappedMediaPacketReader(
            previousHandle, candidateLower, previous.FileSize, targetPids, progress);
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var candidate = await scanReader.ReadNextAsync(cancellationToken).ConfigureAwait(false);
            if (candidate is null)
                break;

            if (candidate.Value.EsLength == anchor.Value.Length &&
                candidate.Value.EsHash == anchor.Value.Hash)
            {
                var verified = await VerifyPidMappedOverlapAsync(
                    previousHandle, currentHandle, candidate.Value.Offset, anchor.Value.Offset,
                    previous.FileSize, current.FileSize, pidMap, targetPids, sourcePids,
                    sourceIndex, progress, cancellationToken).ConfigureAwait(false);
                if (verified is not null)
                {
                    return new ContentOverlapMatch(
                        verified.Value.AppendOffset, pidMap,
                        verified.Value.PcrCorrection90k, verified.Value.PtsCorrection90k);
                }
            }

            progress.ReportSearch(
                sourceIndex,
                scanReader.Position - candidateLower,
                previous.FileSize - candidateLower);
        }

        return null;
    }

    private static async Task<PidMappedVerification?> VerifyPidMappedOverlapAsync(
        SafeFileHandle previousHandle,
        SafeFileHandle currentHandle,
        long previousOffset,
        long currentOffset,
        long previousFileSize,
        long currentFileSize,
        IReadOnlyDictionary<int, int> pidMap,
        HashSet<int> targetPids,
        HashSet<int> sourcePids,
        int sourceIndex,
        AnalysisProgressState progress,
        CancellationToken cancellationToken)
    {
        using var previousReader = new MappedMediaPacketReader(
            previousHandle, previousOffset, previousFileSize, targetPids, progress);
        using var currentReader = new MappedMediaPacketReader(
            currentHandle, currentOffset, currentFileSize, sourcePids, progress);

        long? pcrCorrection = null;
        long? ptsCorrection = null;
        var hasPtsPair = false;
        try
        {
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var previous = await previousReader.ReadNextAsync(cancellationToken).ConfigureAwait(false);
                if (previous is null)
                    break;
                var current = await currentReader.ReadNextAsync(cancellationToken).ConfigureAwait(false);
                if (current is null)
                    return null;

                if (!MappedPacketsCorrespond(
                        previous.Value, current.Value, pidMap,
                        ref pcrCorrection, ref ptsCorrection, ref hasPtsPair))
                    return null;

                progress.ReportVerification(
                    sourceIndex,
                    previousReader.Position - previousOffset,
                    previousFileSize - previousOffset);
            }
        }
        finally
        {
            // 读取器在 Dispose 时归还缓冲；验证失败时同样确保及时释放。
        }

        // 不同 PID 的录制必须至少有一个 PES 时间戳可对照，否则无法确认接缝后的
        // 时间轴仍然连续，宁可放弃匹配也不盲目拼接。
        if (!hasPtsPair)
            return null;

        // 前一文件结束后，当前文件的下一个媒体包就是真正需要追加的新内容。
        // 位于其前面的 PSI/空包不会参与输出，裁剪点直接落在该包边界。
        var next = await currentReader.ReadNextAsync(cancellationToken).ConfigureAwait(false);
        var appendOffset = next?.Offset ?? currentFileSize;
        if (appendOffset < AnchorBytes || appendOffset > currentFileSize)
            return null;

        return new PidMappedVerification(
            appendOffset,
            pcrCorrection ?? 0,
            ptsCorrection ?? 0);
    }

    private static bool MappedPacketsCorrespond(
        MappedMediaPacket previous,
        MappedMediaPacket current,
        IReadOnlyDictionary<int, int> pidMap,
        ref long? pcrCorrection,
        ref long? ptsCorrection,
        ref bool hasPtsPair)
    {
        if (!pidMap.TryGetValue(current.Pid, out var targetPid) || targetPid != previous.Pid)
            return false;
        if (previous.PayloadStart != current.PayloadStart)
            return false;
        if (previous.TransportError || current.TransportError ||
            previous.ScramblingControl != 0 || current.ScramblingControl != 0)
            return false;
        if (previous.EsLength != current.EsLength ||
            previous.EsHash != current.EsHash ||
            !previous.Es.Span.SequenceEqual(current.Es.Span))
            return false;

        if (previous.Pts is { } previousPts && current.Pts is { } currentPts)
        {
            hasPtsPair = true;
            var delta = NormalizeTimestampDelta(previousPts - currentPts);
            if (ptsCorrection is null)
                ptsCorrection = delta;
            else if (ptsCorrection.Value != delta)
                return false;
        }
        else if (previous.Pts is not null || current.Pts is not null)
        {
            return false;
        }

        if (previous.Dts is { } previousDts && current.Dts is { } currentDts)
        {
            if (NormalizeTimestampDelta(previousDts - currentDts) !=
                NormalizeTimestampDelta(previous.Pts!.Value - current.Pts!.Value))
                return false;
        }
        else if (previous.Dts is not null || current.Dts is not null)
        {
            return false;
        }

        if (previous.Pcr is { } previousPcr && current.Pcr is { } currentPcr)
        {
            // 两个录制工具的 PCR 插入节奏可能不同，不能用逐包 PCR 差值作为匹配条件。
            // 记录离接缝最近的一次差值，输出时只对后续 PCR 施加固定校正。
            pcrCorrection = NormalizeTimestampDelta(previousPcr - currentPcr);
        }
        return true;
    }

    private static long NormalizeTimestampDelta(long delta)
    {
        delta %= TimestampWrap90k;
        if (delta >= TimestampWrap90k / 2)
            delta -= TimestampWrap90k;
        else if (delta < -TimestampWrap90k / 2)
            delta += TimestampWrap90k;
        return delta;
    }

    private static bool TryGetElementaryPayloadRange(
        ReadOnlySpan<byte> packet,
        TsPacketInfo info,
        out int esOffset,
        out int esLength)
    {
        esOffset = 0;
        esLength = 0;
        if (!info.HasPayload)
            return false;
        var payloadOffset = info.PayloadOffset;
        var payloadLength = PacketSize - payloadOffset;
        if (payloadLength <= 0)
            return false;

        if (!info.PayloadStart)
        {
            esOffset = payloadOffset;
            esLength = payloadLength;
            return true;
        }

        // 仅接受完整位于当前包内的 MPEG-2 PES 头；无法确认边界的包不参与 ES 匹配。
        if (payloadLength < 9 ||
            packet[payloadOffset] != 0 ||
            packet[payloadOffset + 1] != 0 ||
            packet[payloadOffset + 2] != 1)
            return false;
        var headerLength = 9 + packet[payloadOffset + 8];
        if (headerLength > payloadLength)
            return false;
        esOffset = payloadOffset + headerLength;
        esLength = payloadLength - headerLength;
        return esLength > 0;
    }

    private static ulong ComputePayloadHash(ReadOnlySpan<byte> payload)
    {
        var hash = 0x9E3779B185EBCA87UL ^ (uint)payload.Length;
        while (payload.Length >= 8)
        {
            hash ^= BinaryPrimitives.ReadUInt64LittleEndian(payload);
            hash = BitOperations.RotateLeft(hash * 0xC2B2AE3D27D4EB4FUL, 31);
            payload = payload[8..];
        }
        ulong tail = 0;
        for (var index = 0; index < payload.Length; index++)
            tail |= (ulong)payload[index] << (index * 8);
        hash ^= tail;
        hash *= 0x165667B19E3779F9UL;
        hash ^= hash >> 29;
        return hash;
    }

    private sealed class MappedMediaPacketReader : IDisposable
    {
        private readonly SafeFileHandle _handle;
        private readonly long _fileSize;
        private readonly HashSet<int> _pids;
        private readonly AnalysisProgressState? _progress;
        private readonly byte[] _buffer = ArrayPool<byte>.Shared.Rent(MappedMediaBufferPackets * PacketSize);
        private long _nextReadOffset;
        private long _bufferFileOffset;
        private int _packetCount;
        private int _packetIndex;
        private bool _disposed;

        public MappedMediaPacketReader(
            SafeFileHandle handle,
            long startOffset,
            long fileSize,
            HashSet<int> pids,
            AnalysisProgressState? progress)
        {
            _handle = handle;
            _fileSize = fileSize;
            _pids = pids;
            _progress = progress;
            _nextReadOffset = AlignUp(startOffset);
            _bufferFileOffset = _nextReadOffset;
        }

        public long Position => _bufferFileOffset + _packetIndex * PacketSize;

        public async ValueTask<MappedMediaPacket?> ReadNextAsync(CancellationToken cancellationToken)
        {
            while (true)
            {
                while (_packetIndex < _packetCount)
                {
                    var packetOffsetInBuffer = _packetIndex * PacketSize;
                    var packetOffset = _bufferFileOffset + packetOffsetInBuffer;
                    var packet = _buffer.AsSpan(packetOffsetInBuffer, PacketSize);
                    _packetIndex++;

                    if (!TsPacketParser.TryParse(packet, out var info) ||
                        !_pids.Contains(info.Pid) ||
                        !TryGetElementaryPayloadRange(packet, info, out var esOffset, out var esLength))
                        continue;

                    long? pts = null;
                    long? dts = null;
                    if (info.PayloadStart &&
                        TsTimestampFieldCodec.TryLocatePesTimestamps(packet, out var ptsOffset, out var dtsOffset))
                    {
                        pts = TsTimestampFieldCodec.ReadPesTimestamp(packet[ptsOffset..(ptsOffset + 5)]);
                        if (dtsOffset >= 0)
                            dts = TsTimestampFieldCodec.ReadPesTimestamp(packet[dtsOffset..(dtsOffset + 5)]);
                    }
                    long? pcr = null;
                    if (TsTimestampFieldCodec.TryReadPcr(packet, out var rawPcr, out _, out _))
                        pcr = rawPcr;

                    var elementary = packet.Slice(esOffset, esLength);
                    return new MappedMediaPacket(
                        packetOffset,
                        info.Pid,
                        info.PayloadStart,
                        info.TransportError,
                        info.ScramblingControl,
                        _buffer.AsMemory(packetOffsetInBuffer + esOffset, esLength),
                        ComputePayloadHash(elementary),
                        pts,
                        dts,
                        pcr);
                }

                if (!await RefillAsync(cancellationToken).ConfigureAwait(false))
                    return null;
            }
        }

        private async ValueTask<bool> RefillAsync(CancellationToken cancellationToken)
        {
            if (_nextReadOffset >= _fileSize)
                return false;
            var remaining = _fileSize - _nextReadOffset;
            var readLength = (int)Math.Min(MappedMediaBufferPackets * PacketSize, remaining);
            readLength -= readLength % PacketSize;
            if (readLength <= 0)
                return false;

            await ReadExactlyAtAsync(
                _handle,
                _buffer.AsMemory(0, readLength),
                _nextReadOffset,
                cancellationToken).ConfigureAwait(false);
            _progress?.AddBytes(readLength);
            _bufferFileOffset = _nextReadOffset;
            _packetCount = readLength / PacketSize;
            _packetIndex = 0;
            _nextReadOffset += readLength;
            return true;
        }

        public void Dispose()
        {
            if (_disposed)
                return;
            _disposed = true;
            ArrayPool<byte>.Shared.Return(_buffer);
        }
    }

    private static async Task<bool> VerifyContentOverlapAsync(
        SafeFileHandle previousHandle,
        SafeFileHandle currentHandle,
        long previousOffset,
        long currentOffset,
        long length,
        int sourceIndex,
        AnalysisProgressState progress,
        CancellationToken cancellationToken)
    {
        var previousBuffer = ArrayPool<byte>.Shared.Rent(ScanPacketCount * PacketSize);
        var currentBuffer = ArrayPool<byte>.Shared.Rent(ScanPacketCount * PacketSize);
        try
        {
            long verified = 0;
            while (verified < length)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var requested = (int)Math.Min(ScanPacketCount * PacketSize, length - verified);
                await ReadExactlyAtAsync(previousHandle, previousBuffer.AsMemory(0, requested),
                    previousOffset + verified, cancellationToken).ConfigureAwait(false);
                await ReadExactlyAtAsync(currentHandle, currentBuffer.AsMemory(0, requested),
                    currentOffset + verified, cancellationToken).ConfigureAwait(false);
                progress.AddBytes(requested * 2L);
                if (!PacketsMatchIgnoringContinuity(
                        previousBuffer.AsSpan(0, requested),
                        currentBuffer.AsSpan(0, requested)))
                    return false;
                verified += requested;
                progress.ReportVerification(sourceIndex, verified, length);
            }
            return true;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(previousBuffer);
            ArrayPool<byte>.Shared.Return(currentBuffer);
        }
    }

    private static bool PacketsMatchIgnoringContinuity(
        ReadOnlySpan<byte> left,
        ReadOnlySpan<byte> right)
    {
        if (left.Length != right.Length || left.Length % PacketSize != 0)
            return false;
        for (var offset = 0; offset < left.Length; offset += PacketSize)
        {
            var first = left.Slice(offset, PacketSize);
            var second = right.Slice(offset, PacketSize);
            if (first.SequenceEqual(second))
                continue;
            if (!first[..3].SequenceEqual(second[..3]) ||
                (first[3] & 0xF0) != (second[3] & 0xF0) ||
                !first[4..].SequenceEqual(second[4..]))
                return false;
        }
        return true;
    }

    private static async Task<bool> VerifyOverlapAsync(
        SafeFileHandle previousHandle,
        SafeFileHandle currentHandle,
        long previousOffset,
        long overlapBytes,
        int sourceIndex,
        AnalysisProgressState progress,
        CancellationToken cancellationToken)
    {
        var previousBuffer = ArrayPool<byte>.Shared.Rent(CopyBufferBytes);
        var currentBuffer = ArrayPool<byte>.Shared.Rent(CopyBufferBytes);
        try
        {
            long verifiedBytes = 0;
            while (verifiedBytes < overlapBytes)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var requested = (int)Math.Min(CopyBufferBytes, overlapBytes - verifiedBytes);
                await ReadExactlyAtAsync(
                    previousHandle,
                    previousBuffer.AsMemory(0, requested),
                    previousOffset + verifiedBytes,
                    cancellationToken).ConfigureAwait(false);
                await ReadExactlyAtAsync(
                    currentHandle,
                    currentBuffer.AsMemory(0, requested),
                    verifiedBytes,
                    cancellationToken).ConfigureAwait(false);
                progress.AddBytes(requested * 2L);
                if (!previousBuffer.AsSpan(0, requested)
                        .SequenceEqual(currentBuffer.AsSpan(0, requested)))
                    return false;
                verifiedBytes += requested;
                progress.ReportVerification(sourceIndex, verifiedBytes, overlapBytes);
            }
            return true;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(previousBuffer);
            ArrayPool<byte>.Shared.Return(currentBuffer);
        }
    }

    private static int FindBestSignaturePacket(ReadOnlySpan<byte> probe, int packetCount)
    {
        var bestIndex = 0;
        var bestScore = -1;
        var initialCount = Math.Min(AnchorPacketCount, packetCount);
        for (var packetIndex = 0; packetIndex < initialCount; packetIndex++)
        {
            var packet = probe.Slice(packetIndex * PacketSize, PacketSize);
            var score = 0;
            for (var index = 5; index < PacketSize; index++)
            {
                if (packet[index] != packet[index - 1])
                    score++;
            }
            if (score <= bestScore)
                continue;
            bestScore = score;
            bestIndex = packetIndex;
        }

        // 文件开头若恰好是连续空包，则扩大探测范围选取更有区分度的包，
        // 避免对大量重复空包反复执行随机读取和完整复核。
        if (bestScore >= 16)
            return bestIndex;
        for (var packetIndex = initialCount; packetIndex < packetCount; packetIndex++)
        {
            var packet = probe.Slice(packetIndex * PacketSize, PacketSize);
            var score = 0;
            for (var index = 5; index < PacketSize; index++)
            {
                if (packet[index] != packet[index - 1])
                    score++;
            }
            if (score <= bestScore)
                continue;
            bestScore = score;
            bestIndex = packetIndex;
        }
        return bestIndex;
    }

    private static PacketSignature CreateSignature(ReadOnlySpan<byte> packet) => new(
        BinaryPrimitives.ReadUInt64LittleEndian(packet.Slice(4, 8)),
        BinaryPrimitives.ReadUInt64LittleEndian(packet.Slice(48, 8)),
        BinaryPrimitives.ReadUInt64LittleEndian(packet.Slice(92, 8)),
        BinaryPrimitives.ReadUInt64LittleEndian(packet.Slice(136, 8)));

    private static async Task<TsBinaryMergeSourceSnapshot> ValidateSourceAsync(
        string sourcePath,
        CancellationToken cancellationToken)
    {
        var fullPath = Path.GetFullPath(sourcePath);
        var info = new FileInfo(fullPath);
        if (!info.Exists)
            throw new TsBinaryMergeException(TsBinaryMergeErrorCode.SourceMissing, fullPath);
        var layout = await Task.Run(() => TsPacketLayout.Detect(fullPath, cancellationToken), cancellationToken).ConfigureAwait(false);
        if (layout.PacketSize != 0) layout.RequireSupported(standardOnly: true);
        if (info.Length < RequiredSyncPackets * PacketSize || info.Length % PacketSize != 0)
            throw new TsBinaryMergeException(
                TsBinaryMergeErrorCode.InvalidPacketStructure,
                fullPath);

        await using var stream = MediaFileUtil.OpenRead(
            fullPath,
            RequiredSyncPackets * PacketSize,
            FileOptions.Asynchronous | FileOptions.RandomAccess);
        await ValidateOpenStreamAsync(stream, fullPath, cancellationToken).ConfigureAwait(false);
        return new TsBinaryMergeSourceSnapshot(
            fullPath,
            info.Length,
            info.LastWriteTimeUtc);
    }

    private static async Task ValidateOpenStreamAsync(
        FileStream stream,
        string sourcePath,
        CancellationToken cancellationToken)
    {
        var layout = await Task.Run(() => TsPacketLayout.Detect(stream, cancellationToken), cancellationToken).ConfigureAwait(false);
        if (layout.PacketSize != 0) layout.RequireSupported(standardOnly: true);
        if (stream.Length < RequiredSyncPackets * PacketSize || stream.Length % PacketSize != 0)
            throw new TsBinaryMergeException(
                TsBinaryMergeErrorCode.InvalidPacketStructure,
                sourcePath);

        var buffer = ArrayPool<byte>.Shared.Rent(RequiredSyncPackets * PacketSize);
        try
        {
            await ReadExactlyAtAsync(
                stream.SafeFileHandle,
                buffer.AsMemory(0, RequiredSyncPackets * PacketSize),
                0,
                cancellationToken).ConfigureAwait(false);
            for (var packet = 0; packet < RequiredSyncPackets; packet++)
            {
                if (buffer[packet * PacketSize] == 0x47)
                    continue;
                throw new TsBinaryMergeException(
                    TsBinaryMergeErrorCode.InvalidPacketStructure,
                    sourcePath);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static List<TsBinaryMergeSourceSnapshot> SnapshotSources(
        IReadOnlyList<string> sourcePaths,
        IProgress<TsBinaryMergeProgress>? progress,
        CancellationToken cancellationToken)
    {
        var snapshots = new List<TsBinaryMergeSourceSnapshot>(sourcePaths.Count);
        var lastProgressTimestamp = Stopwatch.GetTimestamp();
        for (var index = 0; index < sourcePaths.Count; index++)
        {
            var now = Stopwatch.GetTimestamp();
            if (progress is not null && (index == 0 || index == sourcePaths.Count - 1 ||
                Stopwatch.GetElapsedTime(lastProgressTimestamp, now) >= TimeSpan.FromMilliseconds(100)))
            {
                lastProgressTimestamp = now;
                progress.Report(new TsBinaryMergeProgress(
                    TsBinaryMergeProgressPhase.Validating, index, sourcePaths.Count, 0, 0, 0, 0));
            }
            cancellationToken.ThrowIfCancellationRequested();
            var path = sourcePaths[index];
            var info = new FileInfo(path);
            if (!info.Exists)
                throw new TsBinaryMergeException(TsBinaryMergeErrorCode.SourceMissing, path);
            var layout = TsPacketLayout.Detect(path, cancellationToken);
            if (layout.PacketSize != 0) layout.RequireSupported(standardOnly: true);
            if (info.Length < RequiredSyncPackets * PacketSize || info.Length % PacketSize != 0)
                throw new TsBinaryMergeException(
                    TsBinaryMergeErrorCode.InvalidPacketStructure,
                    path);
            snapshots.Add(new TsBinaryMergeSourceSnapshot(
                path,
                info.Length,
                info.LastWriteTimeUtc));
        }
        return snapshots;
    }

    private static void ValidateAnalysis(
        TsBinaryMergeAnalysis analysis,
        IReadOnlyList<TsBinaryMergeSourceSnapshot> sources)
    {
        if (analysis.Sources.Count != sources.Count || analysis.Joins.Count != sources.Count - 1)
            throw new TsBinaryMergeException(TsBinaryMergeErrorCode.AnalysisSourceMismatch);
        for (var index = 0; index < sources.Count; index++)
        {
            var analyzed = analysis.Sources[index];
            var current = sources[index];
            if (!PathsEqual(analyzed.FilePath, current.FilePath) ||
                analyzed.FileSize != current.FileSize ||
                analyzed.LastWriteTimeUtc != current.LastWriteTimeUtc)
                throw new TsBinaryMergeException(
                    TsBinaryMergeErrorCode.AnalysisSourceMismatch,
                    current.FilePath);
        }
    }

    private static void EnsureSourceUnchanged(TsBinaryMergeSourceSnapshot snapshot)
    {
        var info = new FileInfo(snapshot.FilePath);
        if (!info.Exists || info.Length != snapshot.FileSize ||
            info.LastWriteTimeUtc != snapshot.LastWriteTimeUtc)
            throw new TsBinaryMergeException(
                TsBinaryMergeErrorCode.SourceChanged,
                snapshot.FilePath);
    }

    private static async Task ReadExactlyAtAsync(
        SafeFileHandle handle,
        Memory<byte> destination,
        long fileOffset,
        CancellationToken cancellationToken)
    {
        var read = 0;
        while (read < destination.Length)
        {
            var count = await RandomAccess.ReadAsync(
                handle,
                destination[read..],
                fileOffset + read,
                cancellationToken).ConfigureAwait(false);
            if (count <= 0)
                throw new EndOfStreamException();
            read += count;
        }
    }

    private static long AlignDown(long value) => value / PacketSize * PacketSize;

    private static long AlignUp(long value) =>
        value <= 0 ? 0 : (value + PacketSize - 1) / PacketSize * PacketSize;

    private static string BuildTemporaryPath(string outputPath)
    {
        var directory = Path.GetDirectoryName(outputPath)!;
        var fileName = Path.GetFileName(outputPath);
        return Path.Combine(directory, $".{fileName}.{Guid.NewGuid():N}.tmp");
    }

    private static bool PathsEqual(string left, string right) => string.Equals(
        Path.GetFullPath(left).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
        Path.GetFullPath(right).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
        OperatingSystem.IsLinux() ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase);

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
                File.Delete(path);
        }
        catch
        {
            // 清理失败不能覆盖原始异常。
        }
    }

    private readonly record struct PacketSignature(
        ulong First,
        ulong Second,
        ulong Third,
        ulong Fourth);

    private sealed class ContinuityRewriter
    {
        private readonly bool[] _seen = new bool[0x2000];
        private readonly int[] _last = new int[0x2000];
        private readonly bool[] _offsetSet = new bool[0x2000];
        private readonly int[] _offset = new int[0x2000];
        private int _sourceIndex = -1;

        public void BeginSource()
        {
            _sourceIndex++;
            Array.Clear(_offsetSet);
        }

        public void Rewrite(Span<byte> data)
        {
            for (var position = 0; position < data.Length; position += PacketSize)
            {
                var packet = data.Slice(position, PacketSize);
                if (packet[0] != 0x47)
                    continue;
                var pid = ((packet[1] & 0x1F) << 8) | packet[2];
                if (pid == 0x1FFF)
                    continue;
                var incoming = packet[3] & 0x0F;
                var hasPayload = (packet[3] & 0x10) != 0 &&
                                 ((packet[3] & 0x20) == 0 || packet[4] < 183);
                if (_sourceIndex > 0 && !_offsetSet[pid])
                {
                    _offsetSet[pid] = true;
                    _offset[pid] = _seen[pid]
                        ? (_last[pid] + (hasPayload ? 1 : 0) - incoming + 16) & 0x0F
                        : 0;
                }
                var adjusted = (_sourceIndex > 0 ? incoming + _offset[pid] : incoming) & 0x0F;
                packet[3] = (byte)((packet[3] & 0xF0) | adjusted);
                _last[pid] = adjusted;
                _seen[pid] = true;
            }
        }
    }

    private sealed class AnalysisProgressState(
        IProgress<TsBinaryMergeProgress>? progress,
        int sourceCount)
    {
        private readonly Stopwatch _stopwatch = Stopwatch.StartNew();
        private long _bytesRead;
        private long _lastReportTimestamp;

        public void AddBytes(long value) => _bytesRead += value;

        public void ReportSearch(int sourceIndex, long processed, long total) =>
            Report(TsBinaryMergeProgressPhase.Searching, sourceIndex, processed, total, 0.8);

        public void ReportVerification(int sourceIndex, long processed, long total) =>
            Report(TsBinaryMergeProgressPhase.Verifying, sourceIndex, processed, total, 0.8, 0.2);

        public void ReportCompleted(int sourceIndex, TsBinaryMergeJoinAnalysis join)
        {
            var completed = 5 + sourceIndex * 95.0 / Math.Max(1, sourceCount - 1);
            progress?.Report(new TsBinaryMergeProgress(
                TsBinaryMergeProgressPhase.Verifying,
                sourceIndex,
                sourceCount,
                _bytesRead,
                0,
                _bytesRead / Math.Max(0.001, _stopwatch.Elapsed.TotalSeconds),
                completed,
                join));
        }

        private void Report(
            TsBinaryMergeProgressPhase phase,
            int sourceIndex,
            long processed,
            long total,
            double phaseScale,
            double phaseOffset = 0)
        {
            var now = Stopwatch.GetTimestamp();
            if (Stopwatch.GetElapsedTime(_lastReportTimestamp, now) < TimeSpan.FromMilliseconds(100))
                return;
            _lastReportTimestamp = now;
            var local = total > 0 ? Math.Clamp(processed / (double)total, 0, 1) : 0;
            local = phaseOffset + local * phaseScale;
            var percent = 5 + ((sourceIndex - 1) + local) * 95.0 /
                          Math.Max(1, sourceCount - 1);
            progress?.Report(new TsBinaryMergeProgress(
                phase,
                sourceIndex,
                sourceCount,
                _bytesRead,
                total,
                _bytesRead / Math.Max(0.001, _stopwatch.Elapsed.TotalSeconds),
                percent));
        }
    }
}
