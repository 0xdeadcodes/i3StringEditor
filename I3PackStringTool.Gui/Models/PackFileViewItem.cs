using System.ComponentModel;
using System.Runtime.CompilerServices;
using I3PackStringTool.Gui.Core;

namespace I3PackStringTool.Gui.Models;

public sealed class PackFileViewItem : INotifyPropertyChanged
{
    private byte[] _data;
    private bool _isModified;
    private string? _cachedText;

    public PackFileViewItem(PackFileRecord rec)
    {
        Index = rec.Index;
        NodeName = rec.NodeName;
        FileName = rec.FileName;
        Flags = rec.Flags;
        Offset = rec.Offset;
        Encoding = rec.Encoding;
        _data = rec.Data;
    }

    public int Index { get; }
    public string NodeName { get; }
    public string FileName { get; }
    public uint Flags { get; }
    public uint Offset { get; }
    public DetectedEncoding Encoding { get; }

    public byte[] Data
    {
        get => _data;
        set
        {
            _data = value;
            _cachedText = null;
            OnPropertyChanged();
            OnPropertyChanged(nameof(Size));
            OnPropertyChanged(nameof(SizeFormatted));
        }
    }

    public int Size => _data.Length;
    public string SizeFormatted => StringCodec.FormatBytes(_data.Length);
    public string FlagsHex => $"0x{Flags:X8}";
    public string OffsetHex => $"0x{Offset:X8}";
    public string EncodingLabel => Encoding switch
    {
        DetectedEncoding.Utf16LeBom => "UTF-16LE",
        DetectedEncoding.Utf8Bom => "UTF-8 BOM",
        DetectedEncoding.Utf8 => "UTF-8",
        _ => "Binary"
    };

    public bool IsText => Encoding != DetectedEncoding.Binary;

    public bool IsModified
    {
        get => _isModified;
        set
        {
            if (_isModified != value)
            {
                _isModified = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(StatusLabel));
            }
        }
    }

    public string StatusLabel => IsModified ? "Modified" : "Clean";

    public string GetDecodedText()
    {
        if (!IsText) return string.Empty;
        _cachedText ??= StringCodec.DecodeToString(_data, Encoding);
        return _cachedText;
    }

    public void ApplyEditedText(string newText)
    {
        if (!IsText) return;
        byte[] encoded = StringCodec.EncodeFromString(newText, Encoding);
        _data = encoded;
        _cachedText = newText;
        IsModified = true;
        OnPropertyChanged(nameof(Size));
        OnPropertyChanged(nameof(SizeFormatted));
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    private void OnPropertyChanged([CallerMemberName] string? prop = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(prop));
}
