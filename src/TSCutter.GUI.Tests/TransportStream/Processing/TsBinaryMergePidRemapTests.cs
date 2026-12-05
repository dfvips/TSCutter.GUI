using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using TSCutter.GUI.Models.TransportStream.Analysis;
using TSCutter.GUI.Models.TransportStream.Processing;
using TSCutter.GUI.Services.TransportStream.Analysis;
using TSCutter.GUI.Services.TransportStream.Processing;
using TSCutter.GUI.Utils.TransportStream.Packets;
using Xunit;

namespace TSCutter.GUI.Tests.TransportStream.Processing;

public sealed class TsBinaryMergePidRemapTests
{
    private const int PacketSize = TsStreamAnalyzer.PacketSize;

    [Fact]
    public async Task ContentOverlapRemapsDifferentPidsAndTimestamps()
    {
        var directory = CreateTemporaryDirectory();
        try
        {
            var livePath = Path.Combine(directory, "live.ts");
            var replayPath = Path.Combine(directory, "replay.ts");
            var outputPath = Path.Combine(directory, "merged.ts");
            var liveLayout = new SourceLayout(0x01FF, 0x0202, 0x007B, 0, 0, 7);
            var replayLayout = new SourceLayout(0x1022, 0x1023, 0x1020, 5, 9, 11);

            var live = BuildFile(0, 4_000, 100_000, liveLayout, out _);
            var replay = BuildFile(2_500, 6_500, 190_000, replayLayout, out var replayMeta);
            await File.WriteAllBytesAsync(livePath, live);
            await File.WriteAllBytesAsync(replayPath, replay);

            var service = new TsBinaryMergeService();
            var analysis = await service.AnalyzeOverlapsAsync(
                [livePath, replayPath],
                5_000L * PacketSize,
                mode: TsBinaryMergeMode.ContentOverlap);

            var join = Assert.Single(analysis.Joins);
            Assert.True(join.HasReliableOverlap);
            Assert.NotNull(join.SourcePidMap);
            Assert.Equal(replayMeta.FirstNewMediaOffset, join.AppendOffset);
            Assert.Equal(-90_000, join.PtsCorrection90k);
            Assert.Equal(-90_000, join.PcrCorrection90k);

            var result = await service.MergeAsync([livePath, replayPath], outputPath, analysis, false);
            var merged = await File.ReadAllBytesAsync(outputPath);

            Assert.Equal(live, merged.Take(live.Length).ToArray());
            var injectedPsiBytes = analysis.OutputPsiSections?
                .Sum(section => (section.Data.Length + 183) / 184 * PacketSize) ?? 0;
            Assert.Equal(
                live.Length + replay.Length - join.AppendOffset -
                replayMeta.PsiBytesAfterCut + injectedPsiBytes,
                result.OutputBytes);
            Assert.Equal(result.OutputBytes, merged.Length);
            Assert.True(injectedPsiBytes > 0);

            var lastContinuity = ReadLastContinuity(live);
            var expected = EnumerateMedia(4_000, 6_500, 100_000).ToArray();
            var actual = ReadMediaPackets(merged.AsSpan(live.Length));
            Assert.Equal(expected.Length, actual.Count);
            for (var index = 0; index < expected.Length; index++)
            {
                var item = expected[index];
                var packet = actual[index];
                Assert.Equal(item.IsVideo ? liveLayout.VideoPid : liveLayout.AudioPid, packet.Pid);
                Assert.Equal(item.PayloadStart, packet.PayloadStart);
                Assert.Equal(item.Es, packet.Es);
                if (item.PayloadStart)
                    Assert.Equal(item.Pts, packet.Pts);
                Assert.Equal(item.Pcr, packet.Pcr);
                if (lastContinuity.TryGetValue(packet.Pid, out var last))
                    Assert.Equal((last + 1) & 0x0F, packet.ContinuityCounter);
                lastContinuity[packet.Pid] = packet.ContinuityCounter;
            }

            Assert.DoesNotContain(actual, packet =>
                packet.Pid is 0x1020 or 0x1022 or 0x1023);
            var tail = merged.AsSpan(live.Length);
            Assert.True(CountPackets(tail, 0) > 0);
            Assert.True(CountPackets(tail, liveLayout.PmtPid) > 0);
            Assert.Equal(0, CountPackets(tail, replayLayout.PmtPid));
            Assert.Equal(0, CountPackets(tail, replayLayout.VideoPid));
            Assert.Equal(0, CountPackets(tail, replayLayout.AudioPid));
        }
        finally
        {
            Directory.Delete(directory, true);
        }
    }

    [Fact]
    public async Task ContentOverlapCarriesPidMapAcrossLaterByteIdenticalJoins()
    {
        var directory = CreateTemporaryDirectory();
        try
        {
            var livePath = Path.Combine(directory, "live.ts");
            var replayPath = Path.Combine(directory, "replay.ts");
            var replayContinuationPath = Path.Combine(directory, "replay-continuation.ts");
            var outputPath = Path.Combine(directory, "merged.ts");
            var liveLayout = new SourceLayout(0x01FF, 0x0202, 0x007B, 0, 0, 7);
            var replayLayout = new SourceLayout(0x1022, 0x1023, 0x1020, 5, 9, 11);

            var live = BuildFile(0, 4_000, 100_000, liveLayout, out _);
            var replay = BuildFile(2_500, 5_000, 190_000, replayLayout, out var replayMeta);

            // 第三个文件模拟同一回放的后续分段：开头就是 B 中 4500 处的媒体包，
            // 没有新的 PSI，因此与 B 的尾部逐字节连续（含连续计数器）。
            var replayItems = EnumerateMedia(2_500, 5_000, 190_000).ToArray();
            var continuationStartIndex = Array.FindIndex(
                replayItems, item => item.LogicalIndex == 4_500);
            var continuationOffset = replayMeta.MediaOffsets[continuationStartIndex];
            var continuationPrefix = replay.AsSpan(continuationOffset).ToArray();
            var prefixContinuity = ReadLastContinuity(continuationPrefix);
            var replayContinuation = continuationPrefix
                .Concat(BuildContinuation(
                    5_000, 6_500, 190_000, replayLayout,
                    prefixContinuity[replayLayout.VideoPid],
                    prefixContinuity[replayLayout.AudioPid]))
                .ToArray();

            await File.WriteAllBytesAsync(livePath, live);
            await File.WriteAllBytesAsync(replayPath, replay);
            await File.WriteAllBytesAsync(replayContinuationPath, replayContinuation);

            var service = new TsBinaryMergeService();
            var analysis = await service.AnalyzeOverlapsAsync(
                [livePath, replayPath, replayContinuationPath],
                8_000L * PacketSize,
                mode: TsBinaryMergeMode.ContentOverlap);

            Assert.Equal(2, analysis.Joins.Count);
            Assert.All(analysis.Joins, join => Assert.True(join.HasReliableOverlap));
            Assert.NotNull(analysis.Joins[0].SourcePidMap);
            // 第二个接缝是逐字节匹配，本身不携带 PID 映射；应由合并阶段继承。
            Assert.Null(analysis.Joins[1].SourcePidMap);

            await service.MergeAsync(
                [livePath, replayPath, replayContinuationPath], outputPath, analysis, false);
            var merged = await File.ReadAllBytesAsync(outputPath);
            Assert.Equal(live, merged.Take(live.Length).ToArray());

            var actual = ReadMediaPackets(merged.AsSpan(live.Length));
            var expected = EnumerateMedia(4_000, 6_500, 100_000).ToArray();
            Assert.Equal(expected.Length, actual.Count);
            for (var index = 0; index < expected.Length; index++)
            {
                var item = expected[index];
                var packet = actual[index];
                Assert.Equal(item.IsVideo ? liveLayout.VideoPid : liveLayout.AudioPid, packet.Pid);
                Assert.Equal(item.Es, packet.Es);
                if (item.PayloadStart)
                    Assert.Equal(item.Pts, packet.Pts);
                Assert.Equal(item.Pcr, packet.Pcr);
            }

            Assert.DoesNotContain(actual, packet =>
                packet.Pid is 0x1020 or 0x1022 or 0x1023);
        }
        finally
        {
            Directory.Delete(directory, true);
        }
    }

    [Fact]
    public async Task ContentOverlapRejectsDifferentPidWithoutMatchingMediaBytes()
    {
        var directory = CreateTemporaryDirectory();
        try
        {
            var livePath = Path.Combine(directory, "live.ts");
            var replayPath = Path.Combine(directory, "replay.ts");
            var live = BuildFile(0, 3_000, 100_000,
                new SourceLayout(0x01FF, 0x0202, 0x007B, 0, 0, 7), out _);
            var replay = BuildFile(1_500, 4_500, 190_000,
                new SourceLayout(0x1022, 0x1023, 0x1020, 5, 9, 11), out var replayMeta);
            // 破坏重叠区间中的一个媒体负载；远端新内容仍正常。
            // 选择重叠中段的包，确保它位于匹配锚点之后、前一文件结尾之前。
            var mediaOffset = replayMeta.MediaOffsets[1_000];
            replay[mediaOffset + 100] ^= 0x5A;
            await File.WriteAllBytesAsync(livePath, live);
            await File.WriteAllBytesAsync(replayPath, replay);

            var analysis = await new TsBinaryMergeService().AnalyzeOverlapsAsync(
                [livePath, replayPath],
                4_000L * PacketSize,
                mode: TsBinaryMergeMode.ContentOverlap);

            Assert.True(analysis.HasUnmatchedJoins);
            Assert.False(Assert.Single(analysis.Joins).HasReliableOverlap);
        }
        finally
        {
            Directory.Delete(directory, true);
        }
    }

    private sealed record SourceLayout(
        int VideoPid,
        int AudioPid,
        int PmtPid,
        int VideoContinuity,
        int AudioContinuity,
        int NullEvery);

    private sealed record MediaItem(
        int LogicalIndex,
        bool IsVideo,
        bool PayloadStart,
        long Pts,
        long? Pcr,
        byte[] Es);

    private sealed class BuiltFileMeta
    {
        public required long FirstNewMediaOffset { get; init; }
        public required long PsiBytesAfterCut { get; init; }
        public required IReadOnlyList<int> MediaOffsets { get; init; }
    }

    private static byte[] BuildFile(
        int logicalStart,
        int logicalEnd,
        long ptsBase,
        SourceLayout layout,
        out BuiltFileMeta meta)
    {
        var continuity = new int[0x2000];
        continuity[layout.VideoPid] = layout.VideoContinuity;
        continuity[layout.AudioPid] = layout.AudioContinuity;
        var bytes = new List<byte>();
        var mediaOffsets = new List<int>();
        long firstNewMediaOffset = -1;
        long psiAfterCut = 0;
        var patVersion = (byte)0;
        var pmtVersion = (byte)0;

        void AppendPsi()
        {
            var pat = TsPsiSectionBuilder.BuildPat(1, patVersion,
                [new TsPsiSectionBuilder.PatProgram(1, layout.PmtPid)]);
            var pmt = TsPsiSectionBuilder.BuildPmt(1, pmtVersion, layout.VideoPid, [],
            [
                new TsPsiSectionBuilder.PmtStream(layout.VideoPid,
                    new TsStreamDefinition { StreamType = TsStreamTypes.H264 }),
                new TsPsiSectionBuilder.PmtStream(layout.AudioPid,
                    new TsStreamDefinition { StreamType = TsStreamTypes.Aac })
            ]);
            bytes.AddRange(BuildSectionPacket(0, pat, continuity));
            bytes.AddRange(BuildSectionPacket(layout.PmtPid, pmt, continuity));
        }

        AppendPsi();
        foreach (var item in EnumerateMedia(logicalStart, logicalEnd, ptsBase))
        {
            if (item.IsVideo && item.LogicalIndex % 1_000 == 0 &&
                item.LogicalIndex != logicalStart)
                AppendPsi();

            var pid = item.IsVideo ? layout.VideoPid : layout.AudioPid;
            var cc = continuity[pid];
            var packet = BuildMediaPacket(item, layout, cc);
            continuity[pid] = (cc + 1) & 0x0F;
            var offset = bytes.Count;
            bytes.AddRange(packet);
            mediaOffsets.Add(offset);
            if (item.LogicalIndex >= 4_000 && firstNewMediaOffset < 0)
                firstNewMediaOffset = offset;

            if (item.LogicalIndex % layout.NullEvery == 0)
                bytes.AddRange(BuildNullPacket());
        }

        if (firstNewMediaOffset < 0)
            firstNewMediaOffset = bytes.Count;

        // PMT/PAT 在裁剪点之后会被输出丢弃；这里只用于精确核对输出大小。
        for (var offset = (int)firstNewMediaOffset; offset + PacketSize <= bytes.Count; offset += PacketSize)
        {
            var pid = ((bytes[offset + 1] & 0x1F) << 8) | bytes[offset + 2];
            if (pid is 0 || pid == layout.PmtPid)
                psiAfterCut += PacketSize;
        }

        meta = new BuiltFileMeta
        {
            FirstNewMediaOffset = firstNewMediaOffset,
            PsiBytesAfterCut = psiAfterCut,
            MediaOffsets = mediaOffsets
        };
        return bytes.ToArray();
    }

    private static byte[] BuildContinuation(
        int logicalStart,
        int logicalEnd,
        long ptsBase,
        SourceLayout layout,
        int videoContinuity,
        int audioContinuity)
    {
        var continuity = new int[0x2000];
        continuity[layout.VideoPid] = videoContinuity;
        continuity[layout.AudioPid] = audioContinuity;
        var bytes = new List<byte>();
        foreach (var item in EnumerateMedia(logicalStart, logicalEnd, ptsBase))
        {
            var pid = item.IsVideo ? layout.VideoPid : layout.AudioPid;
            bytes.AddRange(BuildMediaPacket(item, layout, continuity[pid]));
            continuity[pid] = (continuity[pid] + 1) & 0x0F;
            if (item.LogicalIndex % layout.NullEvery == 0)
                bytes.AddRange(BuildNullPacket());
        }
        return bytes.ToArray();
    }

    private static IEnumerable<MediaItem> EnumerateMedia(int start, int end, long ptsBase)
    {
        for (var index = start; index < end; index++)
        {
            var payloadStart = index % 10 == 0;
            var isVideo = true;
            var pts = ptsBase + index * 3_003L;
            var hasPcr = !payloadStart && index % 20 == 5;
            var esLength = payloadStart ? 170 : hasPcr ? 176 : 184;
            var pcr = hasPcr ? ptsBase + index * 3_003L - 50_000 : (long?)null;
            var es = BuildEs(index, isVideo, esLength);
            yield return new MediaItem(index, isVideo, payloadStart, pts, pcr, es);

            if (index % 5 == 0)
            {
                isVideo = false;
                pts = ptsBase + index * 3_003L - 1_500;
                es = BuildEs(index, isVideo, 170);
                yield return new MediaItem(index, isVideo, PayloadStart: true, pts, Pcr: null, es);
            }
        }
    }

    private static byte[] BuildMediaPacket(MediaItem item, SourceLayout layout, int continuity)
    {
        var pid = item.IsVideo ? layout.VideoPid : layout.AudioPid;
        var packet = new byte[PacketSize];
        packet[0] = 0x47;
        packet[1] = (byte)((item.PayloadStart ? 0x40 : 0) | (pid >> 8));
        packet[2] = (byte)pid;
        if (item.Pcr is { } pcr)
        {
            packet[3] = (byte)(0x30 | continuity);
            packet[4] = 7;
            packet[5] = 0x10;
            TsTimestampFieldCodec.WritePcrBase(packet.AsSpan(6, 5), pcr);
            packet[11] = 0;
            item.Es.CopyTo(packet.AsSpan(12));
            return packet;
        }

        packet[3] = (byte)(0x10 | continuity);
        var payload = packet.AsSpan(4);
        if (item.PayloadStart)
        {
            payload[0] = 0;
            payload[1] = 0;
            payload[2] = 1;
            payload[3] = item.IsVideo ? (byte)0xE0 : (byte)0xC0;
            payload[4] = 0;
            payload[5] = 0;
            payload[6] = 0x80;
            payload[7] = 0x80;
            payload[8] = 0x05;
            WritePts(payload[9..14], item.Pts);
            item.Es.CopyTo(payload[14..]);
        }
        else
        {
            item.Es.CopyTo(payload);
        }
        return packet;
    }

    private static byte[] BuildSectionPacket(int pid, byte[] section, int[] continuity)
    {
        var packet = new byte[PacketSize];
        packet.AsSpan().Fill(0xFF);
        packet[0] = 0x47;
        packet[1] = (byte)(0x40 | (pid >> 8));
        packet[2] = (byte)pid;
        packet[3] = (byte)(0x10 | continuity[pid]);
        continuity[pid] = (continuity[pid] + 1) & 0x0F;
        packet[4] = 0;
        section.CopyTo(packet.AsSpan(5));
        return packet;
    }

    private static byte[] BuildNullPacket()
    {
        var packet = new byte[PacketSize];
        packet.AsSpan().Fill(0xFF);
        packet[0] = 0x47;
        packet[1] = 0x1F;
        packet[2] = 0xFF;
        packet[3] = 0x10;
        return packet;
    }

    private static byte[] BuildEs(int logicalIndex, bool isVideo, int length)
    {
        var result = new byte[length];
        var state = (ulong)(logicalIndex + 1) * 0x9E3779B97F4A7C15UL +
                    (isVideo ? 0x1234UL : 0x5678UL);
        for (var index = 0; index < length; index++)
        {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            result[index] = (byte)(state >> 32);
        }
        return result;
    }

    private static void WritePts(Span<byte> destination, long pts)
    {
        destination[0] = (byte)(0x20 | (((pts >> 30) & 0x07) << 1) | 1);
        destination[1] = (byte)(pts >> 22);
        destination[2] = (byte)((((pts >> 15) & 0x7F) << 1) | 1);
        destination[3] = (byte)(pts >> 7);
        destination[4] = (byte)(((pts & 0x7F) << 1) | 1);
    }

    private sealed record ParsedMediaPacket(
        int Pid,
        bool PayloadStart,
        int ContinuityCounter,
        long Pts,
        long? Pcr,
        byte[] Es);

    private static List<ParsedMediaPacket> ReadMediaPackets(ReadOnlySpan<byte> data)
    {
        var result = new List<ParsedMediaPacket>();
        for (var offset = 0; offset + PacketSize <= data.Length; offset += PacketSize)
        {
            var packet = data.Slice(offset, PacketSize);
            if (!TsPacketParser.TryParse(packet, out var info) ||
                !info.HasPayload ||
                info.Pid == 0x1FFF)
                continue;
            if (info.Pid is 0 or 0x007B or 0x1020)
                continue;

            var payload = packet[info.PayloadOffset..];
            long pts = 0;
            if (info.PayloadStart)
            {
                Assert.True(TsTimestampFieldCodec.TryLocatePesTimestamps(
                    packet, out var ptsOffset, out _));
                pts = TsTimestampFieldCodec.ReadPesTimestamp(packet[ptsOffset..(ptsOffset + 5)]);
                payload = payload[(9 + payload[8])..];
            }
            long? pcr = TsTimestampFieldCodec.TryReadPcr(
                packet, out var rawPcr, out _, out _)
                ? rawPcr
                : null;
            result.Add(new ParsedMediaPacket(
                info.Pid, info.PayloadStart, info.ContinuityCounter, pts, pcr, payload.ToArray()));
        }
        return result;
    }

    private static int CountPackets(ReadOnlySpan<byte> data, int pid)
    {
        var count = 0;
        for (var offset = 0; offset + PacketSize <= data.Length; offset += PacketSize)
        {
            var packet = data.Slice(offset, PacketSize);
            if (TsPacketParser.TryParse(packet, out var info) && info.Pid == pid)
                count++;
        }
        return count;
    }

    private static Dictionary<int, int> ReadLastContinuity(ReadOnlySpan<byte> data)
    {
        var result = new Dictionary<int, int>();
        for (var offset = 0; offset + PacketSize <= data.Length; offset += PacketSize)
        {
            var packet = data.Slice(offset, PacketSize);
            if (!TsPacketParser.TryParse(packet, out var info) || !info.HasPayload)
                continue;
            result[info.Pid] = info.ContinuityCounter;
        }
        return result;
    }

    private static string CreateTemporaryDirectory() => Directory.CreateDirectory(
        Path.Combine(Path.GetTempPath(), $"ts-binary-merge-remap-{Guid.NewGuid():N}")).FullName;
}
