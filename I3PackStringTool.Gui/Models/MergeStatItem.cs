using I3PackStringTool.Gui.Core;

namespace I3PackStringTool.Gui.Models;

public sealed class MergeStatItem
{
    public MergeStatItem(MergeFileResult r)
    {
        Index = r.Index;
        FileName = r.FileName;
        Action = r.Action;
        RefMatched = r.RefMatched;
        FallbackTranslated = r.FallbackTranslated;
        KeptBase = r.KeptBase;
        OutputBytes = r.OutputBytes;
    }

    public int Index { get; }
    public string FileName { get; }
    public string Action { get; }
    public int RefMatched { get; }
    public int FallbackTranslated { get; }
    public int KeptBase { get; }
    public int OutputBytes { get; }
    public string OutputSizeFormatted => StringCodec.FormatBytes(OutputBytes);
}
