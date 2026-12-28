using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace I3PackStringTool.Gui.Core;

public sealed class FileListRecord
{
    public int Index { get; set; }
    public string Path { get; set; } = string.Empty;
    public byte[] ExpectedMd5 { get; set; } = new byte[16];
    public uint Flag { get; set; }
    public uint Type { get; set; }
    public string ExpectedMd5Hex => Convert.ToHexString(ExpectedMd5).ToLowerInvariant();
}

public enum IntegrityStatus
{
    Match,
    Mismatch,
    Missing
}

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

public sealed record PackVirtualEntry(
    string PackPath,
    string VirtualPath,
    uint Flags,
    uint Offset,
    uint Size);

/// <summary>
/// Parser, scanner (multi-node PFN2/PFN3 + loose files), dan auto-rehasher untuk Config.i3Pack -> FileList.dat.
/// Sesuai i3FileIntegrityChecker::_LoadCheksumFromFile (sub_1029420) dan read_from_buffer (sub_102B3B0).
/// </summary>
public static class FileListIntegrity
{
    private static readonly byte[] Trn3Magic = "TRN3"u8.ToArray();

    public static List<FileListRecord> ParseFileListDat(byte[] encryptedDat)
    {
        if (encryptedDat.Length < 8)
        {
            throw new InvalidDataException($"FileList.dat terlalu kecil ({encryptedDat.Length} bytes).");
        }

        byte[] pt = I3PackCrypto.DecryptFileListDat(encryptedDat);
        int count = BinaryPrimitives.ReadInt32LittleEndian(pt.AsSpan(0, 4));
        uint bufSize = BinaryPrimitives.ReadUInt32LittleEndian(pt.AsSpan(4, 4));
        if (count < 0 || bufSize != (uint)pt.Length)
        {
            throw new InvalidDataException(
                $"Header FileList.dat rusak: count={count}, bufSize={bufSize}, fileSize={pt.Length}.");
        }

        List<FileListRecord> list = new(count);
        int off = 8;
        for (int i = 0; i < count; i++)
        {
            if (off + 28 > pt.Length)
            {
                throw new InvalidDataException($"FileList.dat terpotong pada record #{i}.");
            }

            byte[] md5 = pt.AsSpan(off, 16).ToArray();
            uint flag = BinaryPrimitives.ReadUInt32LittleEndian(pt.AsSpan(off + 16, 4));
            uint type = BinaryPrimitives.ReadUInt32LittleEndian(pt.AsSpan(off + 20, 4));
            uint pathLen = BinaryPrimitives.ReadUInt32LittleEndian(pt.AsSpan(off + 24, 4));

            if (pathLen == 0 || off + 28 + pathLen > pt.Length)
            {
                throw new InvalidDataException($"Panjang path tidak valid pada record #{i}: len={pathLen}.");
            }

            if (pt[off + 28 + (int)pathLen - 1] != 0)
            {
                throw new InvalidDataException($"Path record #{i} tidak diakhiri NUL.");
            }

            string relPath = Encoding.ASCII.GetString(pt, off + 28, (int)pathLen - 1);
            list.Add(new FileListRecord
            {
                Index = i,
                Path = relPath,
                ExpectedMd5 = md5,
                Flag = flag,
                Type = type
            });

            off += 28 + (int)pathLen;
        }

        if (off != pt.Length)
        {
            throw new InvalidDataException($"Ada trailing bytes tak terbaca di FileList.dat: read={off}, size={pt.Length}.");
        }

        return list;
    }

    public static byte[] BuildFileListDat(IReadOnlyList<FileListRecord> records)
    {
        int totalSize = 8;
        byte[][] pathBytesList = new byte[records.Count][];
        for (int i = 0; i < records.Count; i++)
        {
            string normalized = records[i].Path.Replace('\\', '/').ToLowerInvariant();
            byte[] ascii = Encoding.ASCII.GetBytes(normalized);
            pathBytesList[i] = ascii;
            totalSize += 28 + ascii.Length + 1;
        }

        byte[] pt = new byte[totalSize];
        BinaryPrimitives.WriteInt32LittleEndian(pt.AsSpan(0, 4), records.Count);
        BinaryPrimitives.WriteUInt32LittleEndian(pt.AsSpan(4, 4), (uint)totalSize);

        int off = 8;
        for (int i = 0; i < records.Count; i++)
        {
            FileListRecord r = records[i];
            if (r.ExpectedMd5.Length != 16)
            {
                throw new InvalidDataException($"MD5 record '{r.Path}' harus 16 byte.");
            }

            r.ExpectedMd5.CopyTo(pt.AsSpan(off, 16));
            BinaryPrimitives.WriteUInt32LittleEndian(pt.AsSpan(off + 16, 4), r.Flag);
            BinaryPrimitives.WriteUInt32LittleEndian(pt.AsSpan(off + 20, 4), r.Type);
            byte[] pb = pathBytesList[i];
            BinaryPrimitives.WriteUInt32LittleEndian(pt.AsSpan(off + 24, 4), (uint)(pb.Length + 1));
            pb.CopyTo(pt.AsSpan(off + 28, pb.Length));
            pt[off + 28 + pb.Length] = 0;
            off += 28 + pb.Length + 1;
        }

        return I3PackCrypto.EncryptFileListDat(pt);
    }

    /// <summary>
    /// Memindai metadata header/node (tanpa membaca seluruh body file) dari 1 file .i3Pack (mendukung multi-node TRN3 + PFN2 &amp; PFN3).
    /// </summary>
    public static List<PackVirtualEntry> IndexSinglePack(string packPath)
    {
        List<PackVirtualEntry> results = [];
        using FileStream fs = new(packPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 16384);
        if (fs.Length < 56) return results;

        byte[] hdr = new byte[56];
        fs.ReadExactly(hdr);
        if (hdr[0] != (byte)'I' || hdr[1] != (byte)'3' || hdr[2] != (byte)'R' || hdr[3] != (byte)'2')
        {
            return results;
        }

        uint dirCount = I3PackCrypto.ReadUInt32LE(hdr, 32);
        ulong dirOff = I3PackCrypto.ReadUInt64LE(hdr, 36);
        ulong dirSize = I3PackCrypto.ReadUInt64LE(hdr, 44);
        if (dirCount == 0 || dirCount > 10000 || dirOff + dirSize > (ulong)fs.Length)
        {
            return results;
        }

        byte[] dirTable = new byte[(int)dirSize];
        fs.Position = (long)dirOff;
        fs.ReadExactly(dirTable);

        Dictionary<uint, string> idToName = new((int)dirCount);
        Dictionary<uint, uint> childToParent = new((int)dirCount);
        List<(uint NodeId, string Name, byte[] NodeBytes)> rawNodes = new((int)dirCount);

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
                ? Encoding.ASCII.GetString(node, 1, nameLen)
                : string.Empty;

            idToName[id] = nodeName;
            rawNodes.Add((id, nodeName, node));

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

        string ResolveNodePrefix(uint nodeId)
        {
            List<string> parts = [];
            HashSet<uint> visited = [];
            uint cur = nodeId;
            while (visited.Add(cur) && idToName.TryGetValue(cur, out string? nm))
            {
                if (!string.IsNullOrEmpty(nm) && nm != "/" && nm != ".")
                {
                    parts.Add(nm);
                }
                if (!childToParent.TryGetValue(cur, out uint parent))
                {
                    break;
                }
                cur = parent;
            }
            parts.Reverse();
            return parts.Count == 0 ? string.Empty : string.Join('/', parts) + "/";
        }

        foreach (var (nodeId, _, node) in rawNodes)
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
            string prefix = ResolveNodePrefix(nodeId);

            for (int fi = 0; fi < fileCount; fi++)
            {
                ReadOnlySpan<byte> rawEnt = node.AsSpan(tblOff + fi * 92, 92);
                byte[] entPt = isPfn3
                    ? I3PackCrypto.DecryptByMask(rawEnt, pfnMask16)
                    : I3PackCrypto.BitRotateDecrypt(rawEnt, 2);

                int nul = Array.IndexOf(entPt, (byte)0, 0, 64);
                int nlen = nul >= 0 ? nul : 64;
                string fname = Encoding.ASCII.GetString(entPt, 0, nlen);
                if (string.IsNullOrEmpty(fname)) continue;

                uint v11 = BinaryPrimitives.ReadUInt32LittleEndian(entPt.AsSpan(64, 4));
                uint v12 = BinaryPrimitives.ReadUInt32LittleEndian(entPt.AsSpan(68, 4));
                uint v13 = BinaryPrimitives.ReadUInt32LittleEndian(entPt.AsSpan(72, 4));
                uint v15 = BinaryPrimitives.ReadUInt32LittleEndian(entPt.AsSpan(80, 4));

                uint fsize = (v12 >> 16) | ((v13 >> 16) << 16);
                uint foff = (v15 & 0xFFFF) | ((v13 & 0xFFFF) << 16);

                string fullVirtual = (prefix + fname).Replace('\\', '/').ToLowerInvariant();
                results.Add(new PackVirtualEntry(packPath, fullVirtual, v11, foff, fsize));
            }
        }

        return results;
    }

    public static IntegrityScanSummary ScanGameIntegrityParallel(
        string gameDir,
        string? configPackPath = null,
        int maxThreads = -1,
        IProgress<WorkProgress>? progress = null,
        Action<string>? log = null,
        CancellationToken ct = default)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        string cfgPack = string.IsNullOrWhiteSpace(configPackPath)
            ? Path.Combine(gameDir, "Pack", "Config.i3Pack")
            : configPackPath;

        if (!File.Exists(cfgPack))
        {
            throw new FileNotFoundException($"Config.i3Pack tidak ditemukan: '{cfgPack}'.");
        }

        log?.Invoke($"[INTEGRITY] Membaca FileList.dat dari '{cfgPack}'...");
        var (cfgFiles, _) = I3PackArchive.ReadAllFilesParallel(cfgPack, maxThreads, null, ct);
        PackFileRecord? flRec = cfgFiles.FirstOrDefault(f => f.FileName.Equals("FileList.dat", StringComparison.OrdinalIgnoreCase))
            ?? throw new InvalidDataException("FileList.dat tidak ditemukan di dalam Config.i3Pack.");

        List<FileListRecord> records = ParseFileListDat(flRec.Data);
        log?.Invoke($"[INTEGRITY] Berhasil dekripsi FileList.dat: {records.Count:N0} record.");

        HashSet<string> neededPaths = new(records.Select(r => r.Path.Replace('\\', '/').ToLowerInvariant()), StringComparer.OrdinalIgnoreCase);

        // Index all .i3Pack files in Pack\ (plus Gui\Loading) in parallel, keeping only entries needed by FileList.dat
        List<string> packFiles = [];
        string packDir = Path.Combine(gameDir, "Pack");
        if (Directory.Exists(packDir))
        {
            // Sort lexicographically to match FindFirstFile order (later packs override earlier ones in i3Pack VFS)
            packFiles.AddRange(Directory.GetFiles(packDir, "*.i3Pack", SearchOption.TopDirectoryOnly)
                .OrderBy(p => Path.GetFileName(p), StringComparer.OrdinalIgnoreCase));
        }

        int threads = maxThreads > 0 ? maxThreads : Environment.ProcessorCount;
        ParallelOptions pOpts = new() { MaxDegreeOfParallelism = threads, CancellationToken = ct };

        log?.Invoke($"[INTEGRITY] Mengindeks {packFiles.Count:N0} arsip .i3Pack secara paralel ({threads} threads)...");
        List<PackVirtualEntry>[] perPackMatches = new List<PackVirtualEntry>[packFiles.Count];
        int indexed = 0;

        Parallel.For(0, packFiles.Count, pOpts, pi =>
        {
            try
            {
                List<PackVirtualEntry> all = IndexSinglePack(packFiles[pi]);
                List<PackVirtualEntry>? matched = null;
                foreach (PackVirtualEntry e in all)
                {
                    if (neededPaths.Contains(e.VirtualPath))
                    {
                        matched ??= [];
                        matched.Add(e);
                    }
                }
                if (matched != null)
                {
                    perPackMatches[pi] = matched;
                }
            }
            catch
            {
                // Skip non-I3R2 or empty packs
            }

            int cur = Interlocked.Increment(ref indexed);
            progress?.Report(new WorkProgress(cur, packFiles.Count + records.Count, $"Index Pack ({cur}/{packFiles.Count})..."));
        });

        // Merge matches preserving deterministic override order (Lotus_Config / later pack overrides earlier pack)
        Dictionary<string, PackVirtualEntry> vfsIndex = new(records.Count, StringComparer.OrdinalIgnoreCase);
        for (int pi = 0; pi < packFiles.Count; pi++)
        {
            List<PackVirtualEntry>? m = perPackMatches[pi];
            if (m == null) continue;
            foreach (PackVirtualEntry e in m)
            {
                vfsIndex[e.VirtualPath] = e;
            }
        }

        // Compute MD5 for each FileList.dat record in parallel
        IntegrityCheckItem[] checkResults = new IntegrityCheckItem[records.Count];
        int checkedCount = 0;

        // Group pack reads per pack file to avoid redundant file handles while keeping high parallelism
        Parallel.For(0, records.Count, pOpts, i =>
        {
            FileListRecord rec = records[i];
            string key = rec.Path.Replace('\\', '/').ToLowerInvariant();
            string looseFullPath = Path.Combine(gameDir, key.Replace('/', Path.DirectorySeparatorChar));

            bool packRequired = (rec.Flag & 4) != 0;
            byte[]? actualMd5 = null;
            string source = "Not Found";

            // In PB VFS: loose file on disk takes priority unless pack-only flag (bit 2 = 4) is set
            if (!packRequired && File.Exists(looseFullPath))
            {
                using FileStream fs = new(looseFullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 65536);
                actualMd5 = MD5.HashData(fs);
                source = "Loose File";
            }
            else if (vfsIndex.TryGetValue(key, out PackVirtualEntry? ve))
            {
                byte[] rawSlice = new byte[ve.Size];
                using (FileStream fs = new(ve.PackPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 65536))
                {
                    fs.Position = ve.Offset;
                    fs.ReadExactly(rawSlice);
                }
                byte[] plain = I3PackCrypto.DecryptPayload(rawSlice, 0, rawSlice.Length, ve.Flags, maxDegreeOfParallelism: 1);
                actualMd5 = MD5.HashData(plain);
                source = Path.GetFileName(ve.PackPath);
            }
            else if (File.Exists(looseFullPath))
            {
                using FileStream fs = new(looseFullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 65536);
                actualMd5 = MD5.HashData(fs);
                source = "Loose (Flag 4!)";
            }

            IntegrityStatus status;
            string actualHex;
            if (actualMd5 == null)
            {
                status = IntegrityStatus.Missing;
                actualHex = "-";
            }
            else
            {
                actualHex = Convert.ToHexString(actualMd5).ToLowerInvariant();
                status = actualMd5.AsSpan().SequenceEqual(rec.ExpectedMd5)
                    ? IntegrityStatus.Match
                    : IntegrityStatus.Mismatch;
            }

            checkResults[i] = new IntegrityCheckItem(
                rec.Index,
                rec.Path,
                rec.Flag,
                rec.Type,
                rec.ExpectedMd5Hex,
                actualHex,
                actualMd5,
                status,
                source);

            int cur = Interlocked.Increment(ref checkedCount);
            progress?.Report(new WorkProgress(packFiles.Count + cur, packFiles.Count + records.Count, $"Verifikasi MD5 ({cur}/{records.Count}): {rec.Path}"));
        });

        sw.Stop();
        int matchCount = checkResults.Count(x => x.Status == IntegrityStatus.Match);
        int mismatchCount = checkResults.Count(x => x.Status == IntegrityStatus.Mismatch);
        int missingCount = checkResults.Count(x => x.Status == IntegrityStatus.Missing);

        log?.Invoke($"[INTEGRITY] Selesai dalam {sw.ElapsedMilliseconds:N0} ms: Match={matchCount:N0}, Mismatch={mismatchCount:N0}, Missing={missingCount:N0} (Packs={packFiles.Count:N0}).");

        return new IntegrityScanSummary(
            gameDir,
            cfgPack,
            records.Count,
            matchCount,
            mismatchCount,
            missingCount,
            packFiles.Count,
            sw.ElapsedMilliseconds,
            records,
            [.. checkResults]);
    }

    public static (int UpdatedCount, string BackupPath) AutoRehashConfigPackParallel(
        string gameDir,
        string? configPackPath = null,
        int maxThreads = -1,
        IProgress<WorkProgress>? progress = null,
        Action<string>? log = null,
        CancellationToken ct = default)
    {
        IntegrityScanSummary scan = ScanGameIntegrityParallel(gameDir, configPackPath, maxThreads, progress, log, ct);
        string cfgPack = scan.ConfigPackPath;

        // Create timestamped backup if .bak does not exist yet
        string backupPath = cfgPack + ".bak";
        if (!File.Exists(backupPath))
        {
            File.Copy(cfgPack, backupPath, overwrite: false);
            log?.Invoke($"[BACKUP] Backup asli dibuat: {backupPath}");
        }
        else
        {
            log?.Invoke($"[BACKUP] Backup asli sudah ada: {backupPath}");
        }

        int updated = 0;
        List<FileListRecord> newRecords = new(scan.RawRecords.Count);
        for (int i = 0; i < scan.RawRecords.Count; i++)
        {
            FileListRecord orig = scan.RawRecords[i];
            IntegrityCheckItem chk = scan.Items[i];
            byte[] md5ToUse = orig.ExpectedMd5;
            if (chk.Status == IntegrityStatus.Mismatch && chk.ActualMd5Bytes != null)
            {
                md5ToUse = chk.ActualMd5Bytes;
                updated++;
                log?.Invoke($"[REHASH] {orig.Path} ({chk.SourceLocation}): {orig.ExpectedMd5Hex[..10]}.. -> {chk.ActualMd5[..10]}..");
            }

            newRecords.Add(new FileListRecord
            {
                Index = orig.Index,
                Path = orig.Path,
                ExpectedMd5 = md5ToUse,
                Flag = orig.Flag,
                Type = orig.Type
            });
        }

        byte[] newFileListDat = BuildFileListDat(newRecords);

        // Self-verify round-trip parse of new FileList.dat
        List<FileListRecord> verifyRecs = ParseFileListDat(newFileListDat);
        if (verifyRecs.Count != newRecords.Count)
        {
            throw new InvalidDataException("Verifikasi ulang FileList.dat gagal.");
        }

        var (cfgFiles, cfgManifest) = I3PackArchive.ReadAllFilesParallel(cfgPack, maxThreads, null, ct);
        Dictionary<string, byte[]> payloads = new(StringComparer.OrdinalIgnoreCase);
        foreach (PackFileRecord f in cfgFiles)
        {
            payloads[f.FileName] = f.FileName.Equals("FileList.dat", StringComparison.OrdinalIgnoreCase)
                ? newFileListDat
                : f.Data;
        }

        string tempOut = cfgPack + ".tmp";
        I3PackArchive.BuildAndVerifyPackParallel(cfgManifest, payloads, tempOut, maxThreads, progress, log, ct);
        File.Move(tempOut, cfgPack, overwrite: true);
        // Re-sign using the final filename ("CONFIG.I3PACK", NOT "CONFIG.I3PACK.TMP"!)
        byte[] finalProt = I3PackCrypto.SignPackFile(cfgPack);
        var (_, _, ok) = I3PackCrypto.VerifyProtectionCode(cfgPack);
        if (!ok)
        {
            throw new InvalidDataException("Verifikasi ProtectionCode akhir pada Config.i3Pack gagal.");
        }

        log?.Invoke($"[OK] Config.i3Pack berhasil di-rehash ({updated} MD5 diperbarui) & ditandatangani (ProtectionCode={Convert.ToHexString(finalProt)}).");
        return (updated, backupPath);
    }
}
