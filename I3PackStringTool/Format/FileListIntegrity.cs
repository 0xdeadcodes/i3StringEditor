using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using I3PackStringTool.Crypto;

namespace I3PackStringTool.Format;

public sealed class FileListRecord
{
    public int Index { get; set; }
    public string Path { get; set; } = string.Empty;
    public byte[] ExpectedMd5 { get; set; } = new byte[16];
    public uint Flag { get; set; }
    public uint Type { get; set; }
    public string ExpectedMd5Hex => Convert.ToHexString(ExpectedMd5).ToLowerInvariant();
}

public enum IntegrityStatus { Match, Mismatch, Missing }

public sealed record IntegrityCheckItem(
    int Index,
    string VirtualPath,
    uint Flag,
    uint Type,
    string ExpectedMd5,
    string ActualMd5,
    byte[]? ActualMd5Bytes,
    IntegrityStatus Status,
    string SourceLocation);

public sealed record PackVirtualEntry(string PackPath, string VirtualPath, uint Flags, uint Offset, uint Size);

public sealed record IntegrityScanSummary(
    string GameDir,
    string ConfigPackPath,
    int TotalRecords,
    int MatchCount,
    int MismatchCount,
    int MissingCount,
    int PacksIndexed,
    long ElapsedMs,
    List<FileListRecord> RawRecords,
    List<IntegrityCheckItem> Items);

public static class FileListIntegrity
{
    private static readonly byte[] Trn3Magic = "TRN3"u8.ToArray();

    public static List<FileListRecord> ParseFileListDat(byte[] encryptedDat)
    {
        if (encryptedDat.Length < 8)
            throw new InvalidDataException($"FileList.dat terlalu kecil ({encryptedDat.Length} bytes).");

        byte[] pt = I3PackCrypto.DecryptFileListDat(encryptedDat);
        int count = BinaryPrimitives.ReadInt32LittleEndian(pt.AsSpan(0, 4));
        uint bufSize = BinaryPrimitives.ReadUInt32LittleEndian(pt.AsSpan(4, 4));
        if (count < 0 || bufSize != (uint)pt.Length)
            throw new InvalidDataException($"Header FileList.dat rusak: count={count}, bufSize={bufSize}, fileSize={pt.Length}.");

        List<FileListRecord> list = new(count);
        int off = 8;
        for (int i = 0; i < count; i++)
        {
            byte[] md5 = pt.AsSpan(off, 16).ToArray();
            uint flag = BinaryPrimitives.ReadUInt32LittleEndian(pt.AsSpan(off + 16, 4));
            uint type = BinaryPrimitives.ReadUInt32LittleEndian(pt.AsSpan(off + 20, 4));
            uint pathLen = BinaryPrimitives.ReadUInt32LittleEndian(pt.AsSpan(off + 24, 4));
            string relPath = Encoding.ASCII.GetString(pt, off + 28, (int)pathLen - 1);
            list.Add(new FileListRecord { Index = i, Path = relPath, ExpectedMd5 = md5, Flag = flag, Type = type });
            off += 28 + (int)pathLen;
        }

        if (off != pt.Length)
            throw new InvalidDataException($"Trailing bytes di FileList.dat: read={off}, size={pt.Length}.");

        return list;
    }

    public static byte[] BuildFileListDat(IReadOnlyList<FileListRecord> records)
    {
        int totalSize = 8;
        byte[][] pathBytes = new byte[records.Count][];
        for (int i = 0; i < records.Count; i++)
        {
            byte[] ascii = Encoding.ASCII.GetBytes(records[i].Path.Replace('\\', '/').ToLowerInvariant());
            pathBytes[i] = ascii;
            totalSize += 28 + ascii.Length + 1;
        }

        byte[] pt = new byte[totalSize];
        BinaryPrimitives.WriteInt32LittleEndian(pt.AsSpan(0, 4), records.Count);
        BinaryPrimitives.WriteUInt32LittleEndian(pt.AsSpan(4, 4), (uint)totalSize);
        int off = 8;
        for (int i = 0; i < records.Count; i++)
        {
            FileListRecord r = records[i];
            r.ExpectedMd5.CopyTo(pt.AsSpan(off, 16));
            BinaryPrimitives.WriteUInt32LittleEndian(pt.AsSpan(off + 16, 4), r.Flag);
            BinaryPrimitives.WriteUInt32LittleEndian(pt.AsSpan(off + 20, 4), r.Type);
            byte[] pb = pathBytes[i];
            BinaryPrimitives.WriteUInt32LittleEndian(pt.AsSpan(off + 24, 4), (uint)(pb.Length + 1));
            pb.CopyTo(pt.AsSpan(off + 28, pb.Length));
            pt[off + 28 + pb.Length] = 0;
            off += 28 + pb.Length + 1;
        }

        return I3PackCrypto.EncryptFileListDat(pt);
    }

    public static List<PackVirtualEntry> IndexSinglePack(string packPath)
    {
        List<PackVirtualEntry> results = [];
        using FileStream fs = new(packPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 16384);
        if (fs.Length < 56) return results;

        byte[] hdr = new byte[56];
        fs.ReadExactly(hdr);
        if (hdr[0] != (byte)'I' || hdr[1] != (byte)'3' || hdr[2] != (byte)'R' || hdr[3] != (byte)'2') return results;

        uint dirCount = I3PackCrypto.ReadUInt32LE(hdr, 32);
        ulong dirOff = I3PackCrypto.ReadUInt64LE(hdr, 36);
        ulong dirSize = I3PackCrypto.ReadUInt64LE(hdr, 44);
        if (dirCount == 0 || dirCount > 10000 || dirOff + dirSize > (ulong)fs.Length) return results;

        byte[] dirTable = new byte[(int)dirSize];
        fs.Position = (long)dirOff;
        fs.ReadExactly(dirTable);

        Dictionary<uint, string> idToName = new((int)dirCount);
        Dictionary<uint, uint> childToParent = new((int)dirCount);
        List<(uint NodeId, byte[] NodeBytes)> rawNodes = new((int)dirCount);

        for (int i = 0; i < dirCount; i++)
        {
            int eo = i * 28;
            if (eo + 28 > dirTable.Length) break;
            uint id = I3PackCrypto.ReadUInt32LE(dirTable, eo + 4);
            ulong off = I3PackCrypto.ReadUInt64LE(dirTable, eo + 12);
            ulong sz = I3PackCrypto.ReadUInt64LE(dirTable, eo + 20);
            if (sz == 0 || sz > 32 * 1024 * 1024 || off + sz > (ulong)fs.Length) continue;

            byte[] node = new byte[(int)sz];
            fs.Position = (long)off;
            fs.ReadExactly(node);

            int nameLen = node[0];
            string nodeName = (nameLen > 0 && 1 + nameLen <= node.Length)
                ? Encoding.ASCII.GetString(node, 1, nameLen) : string.Empty;
            idToName[id] = nodeName;
            rawNodes.Add((id, node));

            int trnPos = node.AsSpan().IndexOf(Trn3Magic);
            if (trnPos >= 0 && trnPos + 76 <= node.Length)
            {
                uint childCount = BinaryPrimitives.ReadUInt32LittleEndian(node.AsSpan(trnPos + 12, 4));
                if (childCount > 0 && childCount < 4096 && trnPos + 76 + (int)childCount * 4 <= node.Length)
                {
                    for (uint ci = 0; ci < childCount; ci++)
                    {
                        uint childId = BinaryPrimitives.ReadUInt32LittleEndian(node.AsSpan(trnPos + 76 + (int)ci * 4, 4));
                        childToParent[childId] = id;
                    }
                }
            }
        }

        string ResolvePrefix(uint nodeId)
        {
            List<string> parts = [];
            HashSet<uint> visited = [];
            uint cur = nodeId;
            while (visited.Add(cur) && idToName.TryGetValue(cur, out string? nm))
            {
                if (!string.IsNullOrEmpty(nm) && nm != "/" && nm != ".") parts.Add(nm);
                if (!childToParent.TryGetValue(cur, out uint parent)) break;
                cur = parent;
            }
            parts.Reverse();
            return parts.Count == 0 ? string.Empty : string.Join('/', parts) + "/";
        }

        foreach (var (nodeId, node) in rawNodes)
        {
            int trnPos = node.AsSpan().IndexOf(Trn3Magic);
            if (trnPos < 0 || trnPos + 76 > node.Length) continue;
            uint childCount = BinaryPrimitives.ReadUInt32LittleEndian(node.AsSpan(trnPos + 12, 4));
            int pfnPos = trnPos + 76 + (int)childCount * 4;
            if (pfnPos + 8 > node.Length) continue;

            byte[] pfnHdr = I3PackCrypto.BitRotateDecrypt(node.AsSpan(pfnPos, 8), 3);
            string magic = Encoding.ASCII.GetString(pfnHdr, 0, 4);
            uint fileCount = BinaryPrimitives.ReadUInt32LittleEndian(pfnHdr.AsSpan(4, 4));
            if (fileCount == 0 || fileCount > 50000) continue;

            bool isPfn3 = magic == "PFN3";
            bool isPfn2 = magic == "PFN2";
            if (!isPfn3 && !isPfn2) continue;

            int tblOff = isPfn3 ? pfnPos + 10 : pfnPos + 8;
            if (tblOff + (long)fileCount * 92 > node.Length) continue;
            ushort pfnMask16 = isPfn3 ? BinaryPrimitives.ReadUInt16LittleEndian(node.AsSpan(pfnPos + 8, 2)) : (ushort)0;
            string prefix = ResolvePrefix(nodeId);

            for (int fi = 0; fi < fileCount; fi++)
            {
                ReadOnlySpan<byte> rawEnt = node.AsSpan(tblOff + fi * 92, 92);
                byte[] entPt = isPfn3
                    ? I3PackCrypto.DecryptByMask(rawEnt, pfnMask16)
                    : I3PackCrypto.BitRotateDecrypt(rawEnt, 2);

                int nul = Array.IndexOf(entPt, (byte)0, 0, 64);
                string fname = Encoding.ASCII.GetString(entPt, 0, nul >= 0 ? nul : 64);
                if (string.IsNullOrEmpty(fname)) continue;

                uint v11 = BinaryPrimitives.ReadUInt32LittleEndian(entPt.AsSpan(64, 4));
                uint v12 = BinaryPrimitives.ReadUInt32LittleEndian(entPt.AsSpan(68, 4));
                uint v13 = BinaryPrimitives.ReadUInt32LittleEndian(entPt.AsSpan(72, 4));
                uint v15 = BinaryPrimitives.ReadUInt32LittleEndian(entPt.AsSpan(80, 4));

                uint fsize = (v12 >> 16) | ((v13 >> 16) << 16);
                uint foff = (v15 & 0xFFFF) | ((v13 & 0xFFFF) << 16);
                results.Add(new PackVirtualEntry(packPath, (prefix + fname).Replace('\\', '/').ToLowerInvariant(), v11, foff, fsize));
            }
        }

        return results;
    }

    public static IntegrityScanSummary ScanGame(string gameDir, string? configPackPath = null)
    {
        Stopwatch sw = Stopwatch.StartNew();
        string cfgPack = string.IsNullOrWhiteSpace(configPackPath)
            ? Path.Combine(gameDir, "Pack", "Config.i3Pack")
            : configPackPath;

        List<PackFileRecord> cfgFiles = I3PackArchive.ReadAllFiles(cfgPack, out _);
        PackFileRecord flRec = cfgFiles.FirstOrDefault(f => f.FileName.Equals("FileList.dat", StringComparison.OrdinalIgnoreCase))
            ?? throw new InvalidDataException("FileList.dat tidak ditemukan di dalam Config.i3Pack.");

        List<FileListRecord> records = ParseFileListDat(flRec.Data);
        HashSet<string> needed = new(records.Select(r => r.Path.Replace('\\', '/').ToLowerInvariant()), StringComparer.OrdinalIgnoreCase);

        string packDir = Path.Combine(gameDir, "Pack");
        string[] packFiles = Directory.Exists(packDir)
            ? [.. Directory.GetFiles(packDir, "*.i3Pack", SearchOption.TopDirectoryOnly).OrderBy(p => Path.GetFileName(p), StringComparer.OrdinalIgnoreCase)]
            : [];

        List<PackVirtualEntry>?[] perPack = new List<PackVirtualEntry>?[packFiles.Length];
        Parallel.For(0, packFiles.Length, pi =>
        {
            try
            {
                List<PackVirtualEntry> all = IndexSinglePack(packFiles[pi]);
                List<PackVirtualEntry>? m = null;
                foreach (PackVirtualEntry e in all)
                {
                    if (needed.Contains(e.VirtualPath))
                    {
                        m ??= [];
                        m.Add(e);
                    }
                }
                perPack[pi] = m;
            }
            catch { }
        });

        Dictionary<string, PackVirtualEntry> vfs = new(records.Count, StringComparer.OrdinalIgnoreCase);
        for (int pi = 0; pi < packFiles.Length; pi++)
        {
            if (perPack[pi] is { } m)
            {
                foreach (PackVirtualEntry e in m) vfs[e.VirtualPath] = e;
            }
        }

        IntegrityCheckItem[] items = new IntegrityCheckItem[records.Count];
        Parallel.For(0, records.Count, i =>
        {
            FileListRecord rec = records[i];
            string key = rec.Path.Replace('\\', '/').ToLowerInvariant();
            string loose = Path.Combine(gameDir, key.Replace('/', Path.DirectorySeparatorChar));
            bool packOnly = (rec.Flag & 4) != 0;

            byte[]? md5 = null;
            string src = "Not Found";
            if (!packOnly && File.Exists(loose))
            {
                using FileStream fs = File.OpenRead(loose);
                md5 = MD5.HashData(fs);
                src = "Loose File";
            }
            else if (vfs.TryGetValue(key, out PackVirtualEntry? ve))
            {
                byte[] raw = new byte[ve.Size];
                using (FileStream fs = new(ve.PackPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 65536))
                {
                    fs.Position = ve.Offset;
                    fs.ReadExactly(raw);
                }
                byte[] plain = I3PackCrypto.DecryptPayload(raw, ve.Flags);
                md5 = MD5.HashData(plain);
                src = Path.GetFileName(ve.PackPath);
            }
            else if (File.Exists(loose))
            {
                using FileStream fs = File.OpenRead(loose);
                md5 = MD5.HashData(fs);
                src = "Loose (Flag 4!)";
            }

            IntegrityStatus st = md5 == null
                ? IntegrityStatus.Missing
                : md5.AsSpan().SequenceEqual(rec.ExpectedMd5) ? IntegrityStatus.Match : IntegrityStatus.Mismatch;

            items[i] = new IntegrityCheckItem(rec.Index, rec.Path, rec.Flag, rec.Type, rec.ExpectedMd5Hex,
                md5 == null ? "-" : Convert.ToHexString(md5).ToLowerInvariant(), md5, st, src);
        });

        sw.Stop();
        return new IntegrityScanSummary(
            gameDir, cfgPack, records.Count,
            items.Count(x => x.Status == IntegrityStatus.Match),
            items.Count(x => x.Status == IntegrityStatus.Mismatch),
            items.Count(x => x.Status == IntegrityStatus.Missing),
            packFiles.Length, sw.ElapsedMilliseconds, records, [.. items]);
    }

    public static (int UpdatedCount, string BackupPath, byte[] FinalProtCode) AutoRehashConfigPack(string gameDir, string? configPackPath = null)
    {
        IntegrityScanSummary scan = ScanGame(gameDir, configPackPath);
        string cfgPack = scan.ConfigPackPath;
        string backupPath = cfgPack + ".bak";
        if (!File.Exists(backupPath))
        {
            File.Copy(cfgPack, backupPath, overwrite: false);
        }

        int updated = 0;
        List<FileListRecord> newRecs = new(scan.RawRecords.Count);
        for (int i = 0; i < scan.RawRecords.Count; i++)
        {
            FileListRecord orig = scan.RawRecords[i];
            IntegrityCheckItem chk = scan.Items[i];
            byte[] md5 = orig.ExpectedMd5;
            if (chk.Status == IntegrityStatus.Mismatch && chk.ActualMd5Bytes != null)
            {
                md5 = chk.ActualMd5Bytes;
                updated++;
                Console.WriteLine($"  [REHASH] {orig.Path} ({chk.SourceLocation}): {orig.ExpectedMd5Hex} -> {chk.ActualMd5}");
            }
            newRecs.Add(new FileListRecord { Index = orig.Index, Path = orig.Path, ExpectedMd5 = md5, Flag = orig.Flag, Type = orig.Type });
        }

        byte[] newDat = BuildFileListDat(newRecs);
        List<PackFileRecord> cfgFiles = I3PackArchive.ReadAllFiles(cfgPack, out PackManifest cfgManifest);
        Dictionary<string, byte[]> payloads = new(StringComparer.OrdinalIgnoreCase);
        foreach (PackFileRecord f in cfgFiles)
        {
            payloads[f.FileName] = f.FileName.Equals("FileList.dat", StringComparison.OrdinalIgnoreCase) ? newDat : f.Data;
        }

        string tmp = cfgPack + ".tmp";
        I3PackArchive.BuildAndVerifyPack(cfgManifest, payloads, tmp);
        File.Move(tmp, cfgPack, overwrite: true);
        byte[] finalProt = I3PackCrypto.SignPackFile(cfgPack);
        var (_, _, ok) = I3PackCrypto.VerifyProtectionCode(cfgPack);
        if (!ok) throw new InvalidDataException("Verifikasi ProtectionCode akhir pada Config.i3Pack gagal.");

        return (updated, backupPath, finalProt);
    }
}
