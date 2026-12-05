using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using TSCutter.GUI.Models.TransportStream.Analysis;
using TSCutter.GUI.Services.TransportStream.Analysis;

namespace TSCutter.GUI.Services.TransportStream.Processing;

/// <summary>
/// 一次二进制合并分析中缓存的节目表信息。用于在同源录制具有不同 PID 时建立
/// 轨道对应关系；只在普通逐包匹配失败后才读取。
/// </summary>
internal sealed record TsBinaryMergeCatalog(
    int TransportStreamId,
    byte PatVersion,
    IReadOnlyList<TsBinaryMergeProgram> Programs);

internal sealed record TsBinaryMergeProgram(
    int ProgramNumber,
    int PmtPid,
    int PcrPid,
    byte PmtVersion,
    byte[] ProgramDescriptors,
    IReadOnlyList<TsBinaryMergeTrack> Tracks);

internal sealed record TsBinaryMergeTrack(
    int Pid,
    byte StreamType,
    byte[] Descriptors);

internal static class TsBinaryMergePidMapping
{
    private const long CatalogProbeBytes = 64L * 1024 * 1024;

    public static async Task<TsBinaryMergeCatalog?> ReadCatalogAsync(
        string path,
        CancellationToken cancellationToken)
    {
        using var analyzer = new TsStreamAnalyzer();
        var result = await analyzer.AnalyzeAsync(
            path,
            progress: null,
            cancellationToken,
            new TsStreamAnalyzeOptions
            {
                InventoryOnly = true,
                MaxBytes = CatalogProbeBytes
            }).ConfigureAwait(false);
        if (result.Programs.Count == 0)
            return null;

        var programs = result.Programs.Values
            .OrderBy(program => program.ProgramNumber)
            .Select(program => new TsBinaryMergeProgram(
                program.ProgramNumber,
                program.PmtPid,
                program.PcrPid,
                program.PmtVersion,
                program.ProgramDescriptors,
                program.StreamDefinitions
                    .Select(definition => new TsBinaryMergeTrack(
                        definition.Key,
                        definition.Value.StreamType,
                        definition.Value.Descriptors))
                    .ToArray()))
            .Where(program => program.Tracks.Count > 0)
            .ToArray();
        if (programs.Length == 0)
            return null;

        return new TsBinaryMergeCatalog(
            result.TransportStreamId,
            result.PatVersion,
            programs);
    }

    /// <summary>
    /// 建立“当前文件 PID → 前一文件 PID”的映射。只接受能按节目号和流类型
    /// 一一确认的轨道；额外轨道会被丢弃，存在视频轨道无法配对时整体放弃。
    /// </summary>
    public static Dictionary<int, int>? BuildMap(
        TsBinaryMergeCatalog target,
        TsBinaryMergeCatalog source)
    {
        var programPairs = PairPrograms(target.Programs, source.Programs);
        if (programPairs is null)
            return null;

        var map = new Dictionary<int, int>();
        foreach (var (targetProgram, sourceProgram) in programPairs)
        {
            var pairedSourcePids = new HashSet<int>();
            var usedTargetPids = new HashSet<int>();
            foreach (var sourceGroup in sourceProgram.Tracks.GroupBy(track => track.StreamType))
            {
                var targetTracks = targetProgram.Tracks
                    .Where(track => track.StreamType == sourceGroup.Key)
                    .ToArray();
                var sourceTracks = sourceGroup.ToArray();

                // 同类型多轨优先用描述符（语言、AC-3 等）配对，再按节目表顺序补齐。
                foreach (var sourceTrack in sourceTracks)
                {
                    var targetTrack = targetTracks.FirstOrDefault(track =>
                        !usedTargetPids.Contains(track.Pid) &&
                        track.Descriptors.AsSpan().SequenceEqual(sourceTrack.Descriptors));
                    if (targetTrack is null)
                        continue;
                    map[sourceTrack.Pid] = targetTrack.Pid;
                    pairedSourcePids.Add(sourceTrack.Pid);
                    usedTargetPids.Add(targetTrack.Pid);
                }

                var remainingTargets = targetTracks
                    .Where(track => !usedTargetPids.Contains(track.Pid))
                    .ToArray();
                var targetIndex = 0;
                foreach (var sourceTrack in sourceTracks)
                {
                    if (pairedSourcePids.Contains(sourceTrack.Pid) ||
                        targetIndex >= remainingTargets.Length)
                        continue;
                    var targetTrack = remainingTargets[targetIndex++];
                    map[sourceTrack.Pid] = targetTrack.Pid;
                    pairedSourcePids.Add(sourceTrack.Pid);
                    usedTargetPids.Add(targetTrack.Pid);
                }
            }

            var targetHasVideo = targetProgram.Tracks.Any(track => TsStreamTypes.IsVideo(track.StreamType));
            var sourceHasVideo = sourceProgram.Tracks.Any(track => TsStreamTypes.IsVideo(track.StreamType));
            if (sourceHasVideo != targetHasVideo)
                return null;
            if (targetHasVideo &&
                !sourceProgram.Tracks.Any(track =>
                    TsStreamTypes.IsVideo(track.StreamType) && pairedSourcePids.Contains(track.Pid)))
                return null;
            // PCR 必须映射到目标节目实际使用的 PCR PID，否则接缝后的 PCR
            // 会落在目标节目表未声明为 PCR 的轨道上。
            if (sourceProgram.PcrPid >= 0 &&
                (!map.TryGetValue(sourceProgram.PcrPid, out var mappedPcrPid) ||
                 mappedPcrPid != targetProgram.PcrPid))
                return null;
        }

        return map.Count > 0 ? map : null;
    }

    private static List<(TsBinaryMergeProgram Target, TsBinaryMergeProgram Source)>? PairPrograms(
        IReadOnlyList<TsBinaryMergeProgram> targetPrograms,
        IReadOnlyList<TsBinaryMergeProgram> sourcePrograms)
    {
        if (targetPrograms.Count == 0 || sourcePrograms.Count == 0)
            return null;

        if (targetPrograms.Count == 1 && sourcePrograms.Count == 1)
            return [(targetPrograms[0], sourcePrograms[0])];

        if (targetPrograms.Count != sourcePrograms.Count)
            return null;
        var targetByNumber = targetPrograms.ToDictionary(program => program.ProgramNumber);
        var pairs = new List<(TsBinaryMergeProgram, TsBinaryMergeProgram)>(sourcePrograms.Count);
        foreach (var sourceProgram in sourcePrograms)
        {
            if (!targetByNumber.TryGetValue(sourceProgram.ProgramNumber, out var targetProgram))
                return null;
            pairs.Add((targetProgram, sourceProgram));
        }
        return pairs;
    }
}
