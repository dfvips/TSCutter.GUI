using System;
using System.Collections.Generic;

namespace TSCutter.GUI.Models.TransportStream.Processing;

internal enum TsBinaryMergeMode
{
    Direct,
    ExactOverlap,
    ContentOverlap
}

internal enum TsBinaryMergeProgressPhase
{
    Validating,
    Searching,
    Verifying,
    Writing
}

internal sealed record TsBinaryMergeSourceSnapshot(
    string FilePath,
    long FileSize,
    DateTime LastWriteTimeUtc);

internal sealed class TsBinaryMergeJoinAnalysis
{
    public required int SourceIndex { get; init; }
    public required int PreviousSourceIndex { get; init; }
    public required long OverlapBytes { get; init; }
    public required long AppendOffset { get; init; }
    public required bool HasReliableOverlap { get; init; }
    public bool IsFullyContained { get; init; }

    /// <summary>
    /// 当前文件 PID → 前一有效文件 PID。仅在两份录制内容同源但 PID 分配不同时生成；
    /// 输出时需要按该映射改写 PID，并丢弃没有对应轨道的节目表/私有流包。
    /// </summary>
    public IReadOnlyDictionary<int, int>? SourcePidMap { get; init; }

    /// <summary>输出接缝处需要施加的 PCR base 校正量（90kHz）。</summary>
    public long PcrCorrection90k { get; init; }

    /// <summary>输出接缝处需要施加的 PES PTS/DTS 校正量（90kHz）。</summary>
    public long PtsCorrection90k { get; init; }

    public bool RequiresPidRemap => SourcePidMap is { Count: > 0 };
}

internal sealed record TsBinaryMergePsiSection(int Pid, byte[] Data);

internal sealed class TsBinaryMergeAnalysis
{
    public required TsBinaryMergeMode Mode { get; init; }
    public required IReadOnlyList<TsBinaryMergeSourceSnapshot> Sources { get; init; }
    public required IReadOnlyList<TsBinaryMergeJoinAnalysis> Joins { get; init; }
    public required long EstimatedOutputBytes { get; init; }
    public bool HasUnmatchedJoins { get; init; }

    /// <summary>
    /// 需要重映射 PID 时，后续文件会丢弃自己的节目表。这里保存以首个文件
    /// 节目结构重建的 PAT/PMT，输出过程中周期性插入，保证长文件随时可解析。
    /// </summary>
    public IReadOnlyList<TsBinaryMergePsiSection>? OutputPsiSections { get; init; }
}

internal readonly record struct TsBinaryMergeProgress(
    TsBinaryMergeProgressPhase Phase,
    int CurrentSourceIndex,
    int SourceCount,
    long BytesProcessed,
    long TotalBytes,
    double BytesPerSecond,
    double Percent,
    TsBinaryMergeJoinAnalysis? CompletedJoin = null);

internal sealed class TsBinaryMergeResult
{
    public required string OutputPath { get; init; }
    public required long OutputBytes { get; init; }
    public required int SourceCount { get; init; }
    public required long RemovedOverlapBytes { get; init; }
    public required int UnmatchedJoinCount { get; init; }
    public required TimeSpan Elapsed { get; init; }
}

internal enum TsBinaryMergeErrorCode
{
    TooFewSources,
    SourceMissing,
    SourceChanged,
    InvalidPacketStructure,
    OutputMatchesSource,
    AnalysisRequired,
    AnalysisSourceMismatch,
    UnmatchedJoin,
    PidRemapIncomplete
}

internal sealed class TsBinaryMergeException(
    TsBinaryMergeErrorCode code,
    params object[] arguments) : Exception
{
    public TsBinaryMergeErrorCode Code { get; } = code;
    public object[] Arguments { get; } = arguments;
}
