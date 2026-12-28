using System.IO;
using System.Text;

namespace I3PackStringTool.Gui.Core;

public enum DetectedEncoding
{
    Utf16LeBom,
    Utf8Bom,
    Utf8,
    Binary
}

public static class StringCodec
{
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private static readonly (string Pt, string En)[] PtEnFallbacks =
    [
        ("Velocidade de Recarregamento", "Reload Speed"),
        ("Velocidade de Troca de Arma", "Weapon Switch Speed"),
        ("Velocidade de Movimento", "Movement Speed"),
        ("Redução de Dano Recebido", "Incoming Damage Reduction"),
        ("Aumenta Precisão", "Increases Accuracy"),
        ("Reduz Recuo", "Reduces Recoil"),
        ("Usa Laser Sight (Botão Direito)", "Uses Laser Sight (Right Click)"),
        ("Zoom com Dot Sight", "Dot Sight Zoom"),
        ("Zoom com Dotsight", "Dot Sight Zoom"),
        ("Usa Dot Sight", "Uses Dot Sight"),
        ("Usa Silenciador", "Uses Silencer"),
        ("Efeito:", "Effect:"),
        ("Defesa ", "Defense "),
        ("Dano↑", "Damage↑"),
        ("Precisão↑", "Accuracy↑"),
        ("Entrar no Campo de Tiro", "Enter Shooting Range"),
        ("Usado para ativar o Passe de Temporada Premium.", "Used to activate the Premium Season Pass."),
        ("Pré-venda do Passe de Temporada", "Season Pass Pre-Order"),
        ("Passe de Temporada Premium ativado", "Premium Season Pass activated"),
        ("Passe de Temporada", "Season Pass"),
        ("Resultado:", "Result:"),
        ("Item Usado:", "Item Used:"),
        ("Arma exclusiva do", "Exclusive weapon from"),
        ("Cartão de nick exclusivo do", "Exclusive NameCard from"),
        ("Cartão de nick representando", "NameCard representing"),
        ("Boina ", "Beret "),
        ("Boné de Comando", "Command Cap"),
        ("Cartão ", "NameCard "),
        ("Chaveiro ", "Charm "),
        ("Base Vermelha", "Red Base"),
        ("Base Azul", "Blue Base"),
        ("Frente Vermelha", "Red Front"),
        ("Frente Azul", "Blue Front"),
        ("Ponto Central", "Center Point"),
        ("Declive Vermelho", "Red Slope"),
        ("Declive Azul", "Blue Slope"),
        ("Esquerda Vermelha", "Red Left"),
        ("Direita Vermelha", "Red Right"),
        ("Esquerda Azul", "Blue Left"),
        ("Direita Azul", "Blue Right"),
        ("Centro Vermelho", "Red Center"),
        ("Centro Azul", "Blue Center"),
        ("Passagem Vermelha", "Red Passage"),
        ("Passagem Azul", "Blue Passage"),
        ("Meio", "Middle"),
    ];

    public static DetectedEncoding DetectEncoding(string fileName, ReadOnlySpan<byte> raw)
    {
        string ext = Path.GetExtension(fileName);
        if (!ext.Equals(".txt", StringComparison.OrdinalIgnoreCase) &&
            !ext.Equals(".ini", StringComparison.OrdinalIgnoreCase) &&
            !ext.Equals(".textdata", StringComparison.OrdinalIgnoreCase))
        {
            return DetectedEncoding.Binary;
        }

        if (raw.Length >= 2 && raw[0] == 0xFF && raw[1] == 0xFE)
        {
            return DetectedEncoding.Utf16LeBom;
        }

        if (raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF)
        {
            return DetectedEncoding.Utf8Bom;
        }

        return DetectedEncoding.Utf8;
    }

    public static string DecodeToString(ReadOnlySpan<byte> raw, DetectedEncoding encoding)
    {
        return encoding switch
        {
            DetectedEncoding.Utf16LeBom => Encoding.Unicode.GetString(raw.Length >= 2 && raw[0] == 0xFF && raw[1] == 0xFE ? raw[2..] : raw),
            DetectedEncoding.Utf8Bom => Encoding.UTF8.GetString(raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF ? raw[3..] : raw),
            DetectedEncoding.Utf8 => Encoding.UTF8.GetString(raw),
            _ => throw new InvalidOperationException("Cannot decode binary file as text.")
        };
    }

    public static byte[] EncodeFromString(string text, DetectedEncoding targetEncoding)
    {
        // Preserve exact line endings (bare \n inside PB multiline string values must NOT become \r\n)
        return targetEncoding switch
        {
            DetectedEncoding.Utf16LeBom => [0xFF, 0xFE, .. Encoding.Unicode.GetBytes(text)],
            DetectedEncoding.Utf8Bom => [0xEF, 0xBB, 0xBF, .. Utf8NoBom.GetBytes(text)],
            DetectedEncoding.Utf8 => Utf8NoBom.GetBytes(text),
            _ => throw new InvalidOperationException("Cannot encode text into binary format.")
        };
    }

    public static DetectedEncoding DecodeFileToUtf8(string inputPath, string outputPath)
    {
        byte[] raw = File.ReadAllBytes(inputPath);
        DetectedEncoding enc = DetectEncoding(Path.GetFileName(inputPath), raw);
        string? dir = Path.GetDirectoryName(Path.GetFullPath(outputPath));
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        if (enc == DetectedEncoding.Binary)
        {
            File.WriteAllBytes(outputPath, raw);
            return enc;
        }

        string text = DecodeToString(raw, enc);
        File.WriteAllText(outputPath, text, Utf8NoBom);
        return enc;
    }

    public static void EncodeFileFromUtf8(string inputPath, string outputPath, DetectedEncoding targetEncoding)
    {
        string? dir = Path.GetDirectoryName(Path.GetFullPath(outputPath));
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        if (targetEncoding == DetectedEncoding.Binary)
        {
            File.Copy(inputPath, outputPath, overwrite: true);
            return;
        }

        byte[] inBytes = File.ReadAllBytes(inputPath);
        DetectedEncoding inEnc = DetectEncoding(Path.GetFileName(inputPath), inBytes);
        string text = DecodeToString(inBytes, inEnc == DetectedEncoding.Binary ? DetectedEncoding.Utf8 : inEnc);
        byte[] encoded = EncodeFromString(text, targetEncoding);
        File.WriteAllBytes(outputPath, encoded);
    }

    public static string TranslatePortugueseFallback(string value)
    {
        string result = value;
        foreach ((string pt, string en) in PtEnFallbacks)
        {
            if (result.Contains(pt, StringComparison.Ordinal))
            {
                result = result.Replace(pt, en, StringComparison.Ordinal);
            }
        }
        return result;
    }

    public static (byte[] MergedBytes, int MatchedRef, int FallbackTranslated, int KeptBase) MergeKeyValueTable(
        byte[] baseRaw, DetectedEncoding baseEnc, byte[] refRaw, DetectedEncoding refEnc)
    {
        string baseText = DecodeToString(baseRaw, baseEnc);
        string refText = DecodeToString(refRaw, refEnc);

        Dictionary<string, string> refExact = new(StringComparer.Ordinal);
        Dictionary<string, string> refTrimmed = new(StringComparer.Ordinal);

        foreach (string line in refText.Split("\r\n"))
        {
            int tab = line.IndexOf('\t');
            if (tab >= 0)
            {
                string key = line[..tab];
                string val = line[(tab + 1)..];
                refExact[key] = val;
                refTrimmed[key.Trim()] = val;
            }
        }

        string[] baseLines = baseText.Split("\r\n");
        string[] outLines = new string[baseLines.Length];
        int matched = 0, fallback = 0, kept = 0;

        for (int i = 0; i < baseLines.Length; i++)
        {
            string line = baseLines[i];
            int tab = line.IndexOf('\t');
            if (tab >= 0)
            {
                string key = line[..tab];
                string val = line[(tab + 1)..];
                if (refExact.TryGetValue(key, out string? refVal) ||
                    refTrimmed.TryGetValue(key.Trim(), out refVal))
                {
                    outLines[i] = $"{key}\t{refVal}";
                    matched++;
                }
                else
                {
                    string translated = TranslatePortugueseFallback(val);
                    if (!string.Equals(translated, val, StringComparison.Ordinal))
                    {
                        fallback++;
                    }
                    else
                    {
                        kept++;
                    }
                    outLines[i] = $"{key}\t{translated}";
                }
            }
            else
            {
                outLines[i] = line;
            }
        }

        string merged = string.Join("\r\n", outLines);
        byte[] outBytes = baseEnc switch
        {
            DetectedEncoding.Utf16LeBom => [0xFF, 0xFE, .. Encoding.Unicode.GetBytes(merged)],
            DetectedEncoding.Utf8Bom => [0xEF, 0xBB, 0xBF, .. Utf8NoBom.GetBytes(merged)],
            _ => Utf8NoBom.GetBytes(merged)
        };
        return (outBytes, matched, fallback, kept);
    }

    public static (byte[] MergedBytes, int ReplacedFields) MergeServerChannelIni(
        byte[] baseRaw, DetectedEncoding baseEnc, byte[] refRaw, DetectedEncoding refEnc)
    {
        string baseText = DecodeToString(baseRaw, baseEnc);
        string refText = DecodeToString(refRaw, refEnc);

        Dictionary<string, Dictionary<string, string>> refSections = new(StringComparer.OrdinalIgnoreCase);
        string? curSec = null;
        foreach (string rawLine in refText.Replace("\r\n", "\n").Split('\n'))
        {
            string trimmed = rawLine.Trim();
            if (trimmed.StartsWith('[') && trimmed.EndsWith(']'))
            {
                curSec = trimmed;
                if (!refSections.ContainsKey(curSec))
                {
                    refSections[curSec] = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                }
            }
            else if (curSec != null && !trimmed.StartsWith(';') && trimmed.Contains('='))
            {
                int eq = trimmed.IndexOf('=');
                string k = trimmed[..eq].Trim();
                string v = trimmed[(eq + 1)..].Trim();
                refSections[curSec][k] = v;
            }
        }

        string[] baseLines = baseText.Split("\r\n");
        string[] outLines = new string[baseLines.Length];
        curSec = null;
        int replaced = 0;

        for (int i = 0; i < baseLines.Length; i++)
        {
            string line = baseLines[i];
            string trimmed = line.Trim();
            if (trimmed.StartsWith('[') && trimmed.EndsWith(']'))
            {
                curSec = trimmed;
                outLines[i] = line;
            }
            else if (curSec != null && !trimmed.StartsWith(';') && trimmed.Contains('='))
            {
                int eq = line.IndexOf('=');
                string k = line[..eq].Trim();
                if (refSections.TryGetValue(curSec, out var kv) && kv.TryGetValue(k, out string? refVal))
                {
                    outLines[i] = $"{k} = {refVal}";
                    replaced++;
                }
                else
                {
                    outLines[i] = line;
                }
            }
            else
            {
                outLines[i] = line;
            }
        }

        string merged = string.Join("\r\n", outLines);
        byte[] outBytes = baseEnc switch
        {
            DetectedEncoding.Utf16LeBom => [0xFF, 0xFE, .. Encoding.Unicode.GetBytes(merged)],
            DetectedEncoding.Utf8Bom => [0xEF, 0xBB, 0xBF, .. Utf8NoBom.GetBytes(merged)],
            _ => Utf8NoBom.GetBytes(merged)
        };
        return (outBytes, replaced);
    }

    public static byte[] MergeSdfText(byte[] baseRaw, DetectedEncoding baseEnc, byte[] refRaw, DetectedEncoding refEnc)
    {
        string baseText = DecodeToString(baseRaw, baseEnc);
        string refText = DecodeToString(refRaw, refEnc);

        HashSet<char> seen = [];
        StringBuilder sb = new(refText.Length + baseText.Length);
        foreach (char ch in refText)
        {
            if (seen.Add(ch)) sb.Append(ch);
        }
        foreach (char ch in baseText)
        {
            if (seen.Add(ch)) sb.Append(ch);
        }

        return [0xFF, 0xFE, .. Encoding.Unicode.GetBytes(sb.ToString())];
    }

    public static string CanonicalLocaleFileName(string fileName)
    {
        string ext = Path.GetExtension(fileName);
        string stem = Path.GetFileNameWithoutExtension(fileName);
        if (stem.StartsWith("StrTbl_Filter_", StringComparison.OrdinalIgnoreCase))
        {
            return fileName;
        }

        int lastUnderscore = stem.LastIndexOf('_');
        if (lastUnderscore > 0)
        {
            string suffix = stem[(lastUnderscore + 1)..];
            if (suffix.Equals("Brazil", StringComparison.OrdinalIgnoreCase) ||
                suffix.Equals("SEAsia", StringComparison.OrdinalIgnoreCase) ||
                suffix.Equals("English", StringComparison.OrdinalIgnoreCase) ||
                suffix.Equals("Indonesia", StringComparison.OrdinalIgnoreCase) ||
                suffix.Equals("Thailand", StringComparison.OrdinalIgnoreCase) ||
                suffix.Equals("Taiwan", StringComparison.OrdinalIgnoreCase) ||
                suffix.Equals("Turkey", StringComparison.OrdinalIgnoreCase) ||
                suffix.Equals("Russia", StringComparison.OrdinalIgnoreCase))
            {
                return stem[..lastUnderscore] + ext;
            }
        }

        return fileName;
    }

    public static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes:N0} B";
        if (bytes < 1024 * 1024) return $"{bytes / 1024.0:F1} KB";
        return $"{bytes / (1024.0 * 1024.0):F2} MB";
    }
}
