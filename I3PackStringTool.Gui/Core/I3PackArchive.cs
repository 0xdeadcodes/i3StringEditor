using System.Buffers.Binary;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace I3PackStringTool.Gui.Core;

public sealed record WorkProgress(int Completed, int Total, string Status)
{
    public double Percentage => Total <= 0 ? 0 : Math.Clamp(Completed * 100.0 / Total, 0, 100);
}

public sealed class PackDirEntry
{
    public uint Type { get; set; }
    public uint Id { get; set; }
    public uint Pad { get; set; }
    public ulong Offset { get; set; }
    public ulong Size { get; set; }
    public string NodeName { get; set; } = string.Empty;
    public bool HasFiles { get; set; }
    public string? RawNodeBase64 { get; set; }
}

public sealed class PackFileEntryMeta
{
    public int Index { get; set; }
    public string FileName { get; set; } = string.Empty;
    public uint Flags { get; set; }
    public uint OriginalSize { get; set; }
    public uint OriginalOffset { get; set; }
    public ushort V12Lo { get; set; }
    public uint V14 { get; set; }
    public ushort V15Hi { get; set; }
    public uint V16 { get; set; }
    public uint V17 { get; set; }
    public string RawEntryPlainBase64 { get; set; } = string.Empty;
    public DetectedEncoding Encoding { get; set; }
}

public sealed class PackManifest
{
    public string SourcePackName { get; set; } = string.Empty;
    public uint DirCount { get; set; }
    public ulong DirTableOffset { get; set; }
    public ulong DirTableSize { get; set; }
    public int FileNodeDirIndex { get; set; }
    public ushort PfnMask16 { get; set; }
    public string HeaderBeforeNode0Base64 { get; set; } = string.Empty;
    public string FileNodePrefixBase64 { get; set; } = string.Empty;
    public List<PackDirEntry> Directories { get; set; } = [];
    public List<PackFileEntryMeta> Files { get; set; } = [];
}

public sealed record PackFileRecord(
    int Index,
    string NodeName,
    string FileName,
    uint Flags,
    uint Size,
    uint Offset,
    DetectedEncoding Encoding,
    byte[] Data);

public sealed record MergeFileResult(
    int Index,
    string FileName,
    string Action,
    int RefMatched,
    int FallbackTranslated,
    int KeptBase,
    int OutputBytes);

public sealed record MergeSummary(
    string OutputPath,
    long OutputFileBytes,
    int TotalRefMatched,
    int TotalFallback,
    int TotalKept,
    List<MergeFileResult> Rows);

public static class I3PackArchive
{
    private static readonly byte[] EncryptedPfn3Magic = [0x82, 0x32, 0x71, 0x98];

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    public static PackManifest ReadManifestJson(string workDir)
    {
        string manifestPath = Path.Combine(workDir, "manifest.json");
        if (!File.Exists(manifestPath))
        {
            throw new FileNotFoundException($"manifest.json tidak ditemukan di '{workDir}'.");
        }

        return JsonSerializer.Deserialize<PackManifest>(File.ReadAllText(manifestPath), JsonOpts)
            ?? throw new InvalidDataException("manifest.json tidak valid.");
    }

    public static (List<PackFileRecord> Files, PackManifest Manifest) ReadAllFilesParallel(
        string packPath,
        int maxThreads = -1,
        IProgress<WorkProgress>? progress = null,
        CancellationToken ct = default)
    {
        byte[] pb = File.ReadAllBytes(packPath);
        if (pb.Length < 56 || pb[0] != (byte)'I' || pb[1] != (byte)'3' || pb[2] != (byte)'R' || pb[3] != (byte)'2')
        {
            throw new InvalidDataException($"'{packPath}' bukan arsip I3R2 .i3Pack yang valid.");
        }

        uint dirCount = I3PackCrypto.ReadUInt32LE(pb, 32);
        ulong dirOff = I3PackCrypto.ReadUInt64LE(pb, 36);
        ulong dirSize = I3PackCrypto.ReadUInt64LE(pb, 44);

        List<PackDirEntry> dirs = [];
        int fileNodeIdx = -1;
        ushort pfnMask16 = 0;
        byte[] fileNodePrefix = [];
        int fileCountInt = 0;
        int tblBaseOffset = 0;
        string fileNodeName = string.Empty;

        for (int i = 0; i < dirCount; i++)
        {
            ct.ThrowIfCancellationRequested();
            int eo = (int)dirOff + i * 28;
            uint type = I3PackCrypto.ReadUInt32LE(pb, eo);
            uint id = I3PackCrypto.ReadUInt32LE(pb, eo + 4);
            uint pad = I3PackCrypto.ReadUInt32LE(pb, eo + 8);
            ulong off = I3PackCrypto.ReadUInt64LE(pb, eo + 12);
            ulong sz = I3PackCrypto.ReadUInt64LE(pb, eo + 20);

            ReadOnlySpan<byte> node = pb.AsSpan((int)off, (int)sz);
            string nodeName = node.Length > 1 && node[0] < node.Length
                ? Encoding.ASCII.GetString(node.Slice(1, node[0]))
                : $"node_{i}";

            int mpos = node.IndexOf(EncryptedPfn3Magic);
            bool hasFiles = false;

            if (mpos >= 0 && mpos + 10 <= node.Length)
            {
                byte[] hdrDec = I3PackCrypto.BitRotateDecrypt(node.Slice(mpos, 8), 3);
                string magic = Encoding.ASCII.GetString(hdrDec, 0, 4);
                uint fileCount = BinaryPrimitives.ReadUInt32LittleEndian(hdrDec.AsSpan(4, 4));
                if (magic == "PFN3" && fileCount > 0)
                {
                    if (fileNodeIdx != -1)
                    {
                        throw new NotSupportedException("Multiple non-empty PFN3 file nodes in a single pack are not supported.");
                    }

                    hasFiles = true;
                    fileNodeIdx = i;
                    fileNodeName = nodeName;
                    fileCountInt = (int)fileCount;
                    pfnMask16 = BinaryPrimitives.ReadUInt16LittleEndian(node.Slice(mpos + 8, 2));
                    fileNodePrefix = node.Slice(0, mpos + 10).ToArray();
                    tblBaseOffset = (int)off + mpos + 10;
                }
            }

            dirs.Add(new PackDirEntry
            {
                Type = type,
                Id = id,
                Pad = pad,
                Offset = off,
                Size = sz,
                NodeName = nodeName,
                HasFiles = hasFiles,
                RawNodeBase64 = hasFiles ? null : Convert.ToBase64String(node)
            });
        }

        if (fileNodeIdx != 0)
        {
            throw new InvalidDataException($"Expected PFN3 file node at dir[0], found at dir[{fileNodeIdx}].");
        }

        PackFileEntryMeta[] fileMetas = new PackFileEntryMeta[fileCountInt];
        PackFileRecord[] records = new PackFileRecord[fileCountInt];
        int done = 0;

        int threads = maxThreads > 0 ? maxThreads : Environment.ProcessorCount;
        ParallelOptions pOpts = new()
        {
            MaxDegreeOfParallelism = threads,
            CancellationToken = ct
        };

        // Decrypt all PFN3 entries and payloads in parallel across CPU cores
        Parallel.For(0, fileCountInt, pOpts, fi =>
        {
            byte[] entPt = I3PackCrypto.DecryptByMask(pb.AsSpan(tblBaseOffset + fi * 92, 92), pfnMask16);
            int nul = Array.IndexOf(entPt, (byte)0, 0, 64);
            int nameLen = nul >= 0 ? nul : 64;
            string fname = Encoding.ASCII.GetString(entPt, 0, nameLen);

            uint v11 = BinaryPrimitives.ReadUInt32LittleEndian(entPt.AsSpan(64, 4));
            uint v12 = BinaryPrimitives.ReadUInt32LittleEndian(entPt.AsSpan(68, 4));
            uint v13 = BinaryPrimitives.ReadUInt32LittleEndian(entPt.AsSpan(72, 4));
            uint v14 = BinaryPrimitives.ReadUInt32LittleEndian(entPt.AsSpan(76, 4));
            uint v15 = BinaryPrimitives.ReadUInt32LittleEndian(entPt.AsSpan(80, 4));
            uint v16 = BinaryPrimitives.ReadUInt32LittleEndian(entPt.AsSpan(84, 4));
            uint v17 = BinaryPrimitives.ReadUInt32LittleEndian(entPt.AsSpan(88, 4));

            uint fsize = (v12 >> 16) | ((v13 >> 16) << 16);
            uint foff = (v15 & 0xFFFF) | ((v13 & 0xFFFF) << 16);

            // Inner chunk crypto stays single-threaded when outer loop is already parallelized
            byte[] plainData = I3PackCrypto.DecryptPayload(pb, (int)foff, (int)fsize, v11, maxDegreeOfParallelism: fileCountInt < 4 ? threads : 1);
            DetectedEncoding enc = StringCodec.DetectEncoding(fname, plainData);

            fileMetas[fi] = new PackFileEntryMeta
            {
                Index = fi,
                FileName = fname,
                Flags = v11,
                OriginalSize = fsize,
                OriginalOffset = foff,
                V12Lo = (ushort)(v12 & 0xFFFF),
                V14 = v14,
                V15Hi = (ushort)(v15 >> 16),
                V16 = v16,
                V17 = v17,
                RawEntryPlainBase64 = Convert.ToBase64String(entPt),
                Encoding = enc
            };

            records[fi] = new PackFileRecord(fi, fileNodeName, fname, v11, fsize, foff, enc, plainData);

            int cur = Interlocked.Increment(ref done);
            progress?.Report(new WorkProgress(cur, fileCountInt, $"Dekripsi: {fname}"));
        });

        ulong node0Off = dirs[0].Offset;
        PackManifest manifest = new()
        {
            SourcePackName = Path.GetFileName(packPath),
            DirCount = dirCount,
            DirTableOffset = dirOff,
            DirTableSize = dirSize,
            FileNodeDirIndex = fileNodeIdx,
            PfnMask16 = pfnMask16,
            HeaderBeforeNode0Base64 = Convert.ToBase64String(pb.AsSpan(0, (int)node0Off)),
            FileNodePrefixBase64 = Convert.ToBase64String(fileNodePrefix),
            Directories = dirs,
            Files = [.. fileMetas]
        };

        return ([.. records], manifest);
    }

    public static PackManifest UnpackParallel(
        string packPath,
        string workDir,
        bool alsoDecodeStrings,
        int maxThreads = -1,
        IProgress<WorkProgress>? progress = null,
        Action<string>? log = null,
        CancellationToken ct = default)
    {
        log?.Invoke($"[UNPACK] Membaca & mendekripsi arsip: {packPath}");
        var (files, manifest) = ReadAllFilesParallel(packPath, maxThreads, progress, ct);

        string rawDir = Path.Combine(workDir, "raw");
        string decodedDir = Path.Combine(workDir, "decoded");
        Directory.CreateDirectory(rawDir);
        if (alsoDecodeStrings)
        {
            Directory.CreateDirectory(decodedDir);
        }

        int total = files.Count;
        int done = 0;
        ParallelOptions pOpts = new()
        {
            MaxDegreeOfParallelism = maxThreads > 0 ? maxThreads : Environment.ProcessorCount,
            CancellationToken = ct
        };

        Parallel.ForEach(files, pOpts, rec =>
        {
            string rawPath = Path.Combine(rawDir, rec.FileName);
            File.WriteAllBytes(rawPath, rec.Data);

            if (alsoDecodeStrings)
            {
                string decPath = Path.Combine(decodedDir, rec.FileName);
                if (rec.Encoding == DetectedEncoding.Binary)
                {
                    File.WriteAllBytes(decPath, rec.Data);
                }
                else
                {
                    string text = StringCodec.DecodeToString(rec.Data, rec.Encoding);
                    File.WriteAllText(decPath, text, new UTF8Encoding(false));
                }
            }

            int cur = Interlocked.Increment(ref done);
            progress?.Report(new WorkProgress(cur, total, $"Ekstrak ({cur}/{total}): {rec.FileName}"));
        });

        string manifestPath = Path.Combine(workDir, "manifest.json");
        File.WriteAllText(manifestPath, JsonSerializer.Serialize(manifest, JsonOpts), Encoding.UTF8);
        log?.Invoke($"[OK] {files.Count} file diekstrak -> {workDir}");
        return manifest;
    }

    public static void RepackFromWorkDirParallel(
        string workDir,
        string outputPackPath,
        bool fromDecoded,
        int maxThreads = -1,
        IProgress<WorkProgress>? progress = null,
        Action<string>? log = null,
        CancellationToken ct = default)
    {
        PackManifest manifest = ReadManifestJson(workDir);
        string rawDir = Path.Combine(workDir, "raw");
        string decodedDir = Path.Combine(workDir, "decoded");
        Directory.CreateDirectory(rawDir);

        int count = manifest.Files.Count;
        byte[][] payloadsOrdered = new byte[count][];
        int done = 0;

        ParallelOptions pOpts = new()
        {
            MaxDegreeOfParallelism = maxThreads > 0 ? maxThreads : Environment.ProcessorCount,
            CancellationToken = ct
        };

        log?.Invoke($"[REPACK] Memproses {count} file (mode={(fromDecoded ? "encode dari decoded\\ UTF-8" : "langsung dari raw\\")})...");
        Parallel.For(0, count, pOpts, i =>
        {
            PackFileEntryMeta meta = manifest.Files[i];
            string rawPath = Path.Combine(rawDir, meta.FileName);
            string decPath = Path.Combine(decodedDir, meta.FileName);

            if (fromDecoded && File.Exists(decPath))
            {
                StringCodec.EncodeFileFromUtf8(decPath, rawPath, meta.Encoding);
            }

            if (!File.Exists(rawPath))
            {
                throw new FileNotFoundException($"File '{meta.FileName}' tidak ditemukan di '{rawDir}'.");
            }

            payloadsOrdered[i] = File.ReadAllBytes(rawPath);
            int cur = Interlocked.Increment(ref done);
            progress?.Report(new WorkProgress(cur, count * 2, $"Encode ({cur}/{count}): {meta.FileName}"));
        });

        Dictionary<string, byte[]> payloadMap = new(count, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < count; i++)
        {
            payloadMap[manifest.Files[i].FileName] = payloadsOrdered[i];
        }

        BuildAndVerifyPackParallel(manifest, payloadMap, outputPackPath, maxThreads, progress, log, ct, progressOffset: count, progressTotal: count * 2);
    }

    public static void BuildAndVerifyPackParallel(
        PackManifest manifest,
        IReadOnlyDictionary<string, byte[]> plainPayloads,
        string outputPackPath,
        int maxThreads = -1,
        IProgress<WorkProgress>? progress = null,
        Action<string>? log = null,
        CancellationToken ct = default,
        int progressOffset = 0,
        int progressTotal = 0)
    {
        byte[] headerBeforeNode0 = Convert.FromBase64String(manifest.HeaderBeforeNode0Base64);
        byte[] fileNodePrefix = Convert.FromBase64String(manifest.FileNodePrefixBase64);

        int count = manifest.Files.Count;
        int totalSteps = progressTotal > 0 ? progressTotal : count * 2;
        byte[][] encryptedPayloads = new byte[count][];
        int done = 0;

        int threads = maxThreads > 0 ? maxThreads : Environment.ProcessorCount;
        ParallelOptions pOpts = new()
        {
            MaxDegreeOfParallelism = threads,
            CancellationToken = ct
        };

        // 1. Parallel payload encryption
        Parallel.For(0, count, pOpts, i =>
        {
            PackFileEntryMeta meta = manifest.Files[i];
            byte[] plain = plainPayloads[meta.FileName];
            encryptedPayloads[i] = I3PackCrypto.EncryptPayload(plain, meta.Flags, maxDegreeOfParallelism: count < 4 ? threads : 1);
            int cur = Interlocked.Increment(ref done);
            progress?.Report(new WorkProgress(progressOffset + cur / 2, totalSteps, $"Enkripsi ({cur}/{count}): {meta.FileName}"));
        });

        // 2. Sequential offset computation & parallel PFN3 entry encryption
        ulong node0Off = manifest.Directories[0].Offset;
        ulong node0Size = (ulong)(fileNodePrefix.Length + count * 92);
        ulong curOffset = node0Off + node0Size;

        uint[] offsets = new uint[count];
        uint[] sizes = new uint[count];
        for (int i = 0; i < count; i++)
        {
            sizes[i] = (uint)encryptedPayloads[i].Length;
            offsets[i] = checked((uint)curOffset);
            curOffset += sizes[i];
        }

        byte[][] encryptedPfnEntries = new byte[count][];
        Parallel.For(0, count, pOpts, i =>
        {
            PackFileEntryMeta meta = manifest.Files[i];
            uint fsize = sizes[i];
            uint foff = offsets[i];

            uint v12 = meta.V12Lo | ((fsize & 0xFFFFu) << 16);
            uint v13 = ((foff >> 16) & 0xFFFFu) | (((fsize >> 16) & 0xFFFFu) << 16);
            uint v15 = (foff & 0xFFFFu) | ((uint)meta.V15Hi << 16);

            byte[] entPlain = Convert.FromBase64String(meta.RawEntryPlainBase64);
            BinaryPrimitives.WriteUInt32LittleEndian(entPlain.AsSpan(64, 4), meta.Flags);
            BinaryPrimitives.WriteUInt32LittleEndian(entPlain.AsSpan(68, 4), v12);
            BinaryPrimitives.WriteUInt32LittleEndian(entPlain.AsSpan(72, 4), v13);
            BinaryPrimitives.WriteUInt32LittleEndian(entPlain.AsSpan(76, 4), meta.V14);
            BinaryPrimitives.WriteUInt32LittleEndian(entPlain.AsSpan(80, 4), v15);
            BinaryPrimitives.WriteUInt32LittleEndian(entPlain.AsSpan(84, 4), meta.V16);
            BinaryPrimitives.WriteUInt32LittleEndian(entPlain.AsSpan(88, 4), meta.V17);

            encryptedPfnEntries[i] = I3PackCrypto.EncryptByMask(entPlain, manifest.PfnMask16);
        });

        List<byte[]> tailNodes = [];
        byte[] outHeader = (byte[])headerBeforeNode0.Clone();
        WriteDirEntry(outHeader, (int)manifest.DirTableOffset, manifest.Directories[0], node0Off, node0Size);

        for (int i = 1; i < manifest.Directories.Count; i++)
        {
            PackDirEntry d = manifest.Directories[i];
            byte[] rawNode = Convert.FromBase64String(d.RawNodeBase64!);
            tailNodes.Add(rawNode);
            WriteDirEntry(outHeader, (int)manifest.DirTableOffset + i * 28, d, curOffset, (ulong)rawNode.Length);
            curOffset += (ulong)rawNode.Length;
        }

        string? outDir = Path.GetDirectoryName(Path.GetFullPath(outputPackPath));
        if (!string.IsNullOrEmpty(outDir)) Directory.CreateDirectory(outDir);

        using (FileStream fs = new(outputPackPath, FileMode.Create, FileAccess.Write, FileShare.None, bufferSize: 131072))
        {
            fs.Write(outHeader);
            fs.Write(fileNodePrefix);
            for (int i = 0; i < count; i++)
            {
                fs.Write(encryptedPfnEntries[i]);
            }
            for (int i = 0; i < count; i++)
            {
                fs.Write(encryptedPayloads[i]);
            }
            foreach (byte[] tn in tailNodes)
            {
                fs.Write(tn);
            }
        }

        // 3. Auto-sign 16-byte I3R2 ProtectionCode (HMAC-MD5 "Zepetto Inc.")
        byte[] protCode = I3PackCrypto.SignPackFile(outputPackPath);
        log?.Invoke($"[SIGN] ProtectionCode HMAC-MD5: {Convert.ToHexString(protCode)}");

        // 4. Parallel Self-Verification (payloads + ProtectionCode)
        log?.Invoke("[VERIFY] Memverifikasi integritas dekripsi & ProtectionCode byte-for-byte...");
        var (_, _, protOk) = I3PackCrypto.VerifyProtectionCode(outputPackPath);
        if (!protOk)
        {
            throw new InvalidDataException("Verifikasi gagal: ProtectionCode HMAC-MD5 tidak cocok.");
        }

        var (verified, verifyManifest) = ReadAllFilesParallel(outputPackPath, maxThreads, progress: null, ct);
        if (verified.Count != count)
        {
            throw new InvalidDataException($"Verifikasi gagal: jumlah file tidak cocok ({verified.Count} != {count}).");
        }

        Parallel.For(0, count, pOpts, i =>
        {
            PackFileRecord rec = verified[i];
            byte[] expected = plainPayloads[rec.FileName];
            if (!rec.Data.AsSpan().SequenceEqual(expected))
            {
                throw new InvalidDataException($"Verifikasi gagal: payload tidak cocok pada '{rec.FileName}'.");
            }
        });

        if (verifyManifest.Directories.Count != manifest.Directories.Count)
        {
            throw new InvalidDataException("Verifikasi gagal: jumlah node direktori tidak cocok.");
        }

        progress?.Report(new WorkProgress(totalSteps, totalSteps, "Selesai & terverifikasi 100%!"));
        log?.Invoke($"[OK] Pack tersimpan & verifikasi 100% LULUS: {outputPackPath} ({new FileInfo(outputPackPath).Length:N0} bytes)");
    }

    public static MergeSummary MergeLocaleParallel(
        string basePackPath,
        string refPackPath,
        string outputPackPath,
        int maxThreads = -1,
        IProgress<WorkProgress>? progress = null,
        Action<string>? log = null,
        CancellationToken ct = default)
    {
        log?.Invoke($"[MERGE] Membaca Base: {basePackPath}");
        var (baseFiles, baseManifest) = ReadAllFilesParallel(basePackPath, maxThreads, null, ct);

        log?.Invoke($"[MERGE] Membaca Reference: {refPackPath}");
        var (refFiles, refManifest) = ReadAllFilesParallel(refPackPath, maxThreads, null, ct);

        Dictionary<string, (PackFileRecord Rec, DetectedEncoding Enc)> refByCanonical = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < refFiles.Count; i++)
        {
            string canon = StringCodec.CanonicalLocaleFileName(refFiles[i].FileName);
            refByCanonical[canon] = (refFiles[i], refManifest.Files[i].Encoding);
        }

        int count = baseFiles.Count;
        byte[][] mergedArray = new byte[count][];
        MergeFileResult[] statArray = new MergeFileResult[count];
        int done = 0;

        ParallelOptions pOpts = new()
        {
            MaxDegreeOfParallelism = maxThreads > 0 ? maxThreads : Environment.ProcessorCount,
            CancellationToken = ct
        };

        Parallel.For(0, count, pOpts, i =>
        {
            PackFileRecord bf = baseFiles[i];
            DetectedEncoding bEnc = baseManifest.Files[i].Encoding;
            string canon = StringCodec.CanonicalLocaleFileName(bf.FileName);

            if (!refByCanonical.TryGetValue(canon, out var refEntry))
            {
                mergedArray[i] = bf.Data;
                statArray[i] = new MergeFileResult(i, bf.FileName, "Kept (No Ref)", 0, 0, 0, bf.Data.Length);
            }
            else if (bf.FileName.EndsWith(".xlsx", StringComparison.OrdinalIgnoreCase))
            {
                mergedArray[i] = refEntry.Rec.Data;
                statArray[i] = new MergeFileResult(i, bf.FileName, "Copied Ref XLSX", 0, 0, 0, refEntry.Rec.Data.Length);
            }
            else if (bf.FileName.Equals("ServerChannel.txt", StringComparison.OrdinalIgnoreCase))
            {
                (byte[] merged, int rep) = StringCodec.MergeServerChannelIni(bf.Data, bEnc, refEntry.Rec.Data, refEntry.Enc);
                mergedArray[i] = merged;
                statArray[i] = new MergeFileResult(i, bf.FileName, $"Merged INI ({rep})", rep, 0, 0, merged.Length);
            }
            else if (bf.FileName.Equals("SDFText.txt", StringComparison.OrdinalIgnoreCase))
            {
                byte[] merged = StringCodec.MergeSdfText(bf.Data, bEnc, refEntry.Rec.Data, refEntry.Enc);
                mergedArray[i] = merged;
                statArray[i] = new MergeFileResult(i, bf.FileName, "Union SDF Glyphs", 0, 0, 0, merged.Length);
            }
            else if (bf.FileName.StartsWith("StrTbl_Filter_", StringComparison.OrdinalIgnoreCase))
            {
                mergedArray[i] = bf.Data;
                statArray[i] = new MergeFileResult(i, bf.FileName, "Kept Base Filter", 0, 0, 0, bf.Data.Length);
            }
            else
            {
                (byte[] merged, int matched, int fb, int kept) = StringCodec.MergeKeyValueTable(bf.Data, bEnc, refEntry.Rec.Data, refEntry.Enc);
                mergedArray[i] = merged;
                statArray[i] = new MergeFileResult(i, bf.FileName, "Merged KV Table", matched, fb, kept, merged.Length);
            }

            int cur = Interlocked.Increment(ref done);
            progress?.Report(new WorkProgress(cur, count * 2, $"Merge ({cur}/{count}): {bf.FileName}"));
        });

        Dictionary<string, byte[]> mergedPayloads = new(count, StringComparer.OrdinalIgnoreCase);
        int totalMatched = 0, totalFb = 0, totalKept = 0;
        for (int i = 0; i < count; i++)
        {
            mergedPayloads[baseFiles[i].FileName] = mergedArray[i];
            totalMatched += statArray[i].RefMatched;
            totalFb += statArray[i].FallbackTranslated;
            totalKept += statArray[i].KeptBase;
        }

        BuildAndVerifyPackParallel(baseManifest, mergedPayloads, outputPackPath, maxThreads, progress, log, ct, progressOffset: count, progressTotal: count * 2);
        long outSize = new FileInfo(outputPackPath).Length;
        log?.Invoke($"[OK] Merge selesai! Ref={totalMatched:N0}, Fallback={totalFb:N0}, Kept={totalKept:N0}");
        return new MergeSummary(outputPackPath, outSize, totalMatched, totalFb, totalKept, [.. statArray]);
    }

    private static void WriteDirEntry(byte[] header, int offset, PackDirEntry d, ulong nodeOffset, ulong nodeSize)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(offset, 4), d.Type);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(offset + 4, 4), d.Id);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(offset + 8, 4), d.Pad);
        BinaryPrimitives.WriteUInt64LittleEndian(header.AsSpan(offset + 12, 8), nodeOffset);
        BinaryPrimitives.WriteUInt64LittleEndian(header.AsSpan(offset + 20, 8), nodeSize);
    }
}
