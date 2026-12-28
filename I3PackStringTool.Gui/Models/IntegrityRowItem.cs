using I3PackStringTool.Gui.Core;

namespace I3PackStringTool.Gui.Models;

public sealed class IntegrityRowItem
{
    public IntegrityRowItem(IntegrityCheckItem item)
    {
        Index = item.Index;
        VirtualPath = item.VirtualPath;
        Flag = item.Flag;
        Type = item.Type;
        ExpectedMd5 = item.ExpectedMd5;
        ActualMd5 = item.ActualMd5;
        Status = item.Status;
        SourceLocation = item.SourceLocation;
    }

    public int Index { get; }
    public string VirtualPath { get; }
    public uint Flag { get; }
    public uint Type { get; }
    public string ExpectedMd5 { get; }
    public string ActualMd5 { get; }
    public IntegrityStatus Status { get; }
    public string SourceLocation { get; }
    public string StatusLabel => Status switch
    {
        IntegrityStatus.Match => "MATCH",
        IntegrityStatus.Mismatch => "MISMATCH",
        _ => "MISSING"
    };
}
