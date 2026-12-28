# i3PackStringEditor-LatestVer

> **.NET 8** · **Windows x64** · **WPF Fluent Dark UI** · **Single-File Self-Contained `.exe`** · **Multi-Threaded Engine**

**i3Pack String Studio (`I3PackStringTool` + `I3PackStringTool.Gui`)** adalah tool **Unpack, Live String Editor, Decode/Encode, Repack, Merge Locale, Auto-Sign `ProtectionCode`, dan Auto-Rehash `FileList.dat`** untuk arsip `.i3Pack` **Point Blank versi terbaru (v3.123+ / format I3R2 PFN2 & PFN3)**.

Dirancang dengan engine kriptografi **multi-thread paralel** lintas core CPU, antarmuka **WPF Modern Dark Slate** yang responsif, serta mendukung kompilasi **single-file `.exe` self-contained** (dapat langsung dijalankan di Windows x64 tanpa perlu menginstal .NET Runtime).

---

## Fitur Utama

### 1. GUI Modern (`I3PackStringTool.Gui`) — 6 Workspace Terintegrasi
* **Explorer & Live String Editor**
  * Buka atau *drag-and-drop* file `.i3Pack` langsung ke jendela aplikasi.
  * Menampilkan statistik arsip secara instan: jumlah file, `PFN3 Mask`, jumlah node direktori, status **`ProtCode: VALID / INVALID`**, dan waktu parse (`ms`).
  * Pratinjau & edit teks langsung (*in-place monospace editor*) dengan fitur **Cari di dalam file**, **Filter nama file**, **Export File**, **Replace File**, **Unpack Semua**, dan **Simpan & Repack `.i3Pack`** tanpa perlu folder kerja manual.
  * Pratinjau Hex otomatis untuk file non-teks (seperti `.xlsx` atau `.dat`).
* **Unpack & Decode**
  * Membongkar seluruh isi `.i3Pack` secara paralel ke folder `raw\` (decrypted), `decoded\` (UTF-8 siap edit), dan `manifest.json`.
* **Encode & Repack**
  * Auto-deteksi & validasi `manifest.json` ketika folder kerja dipilih.
  * Meng-encode ulang file UTF-8 ke encoding asli klien PB (`UTF-16LE BOM`, `UTF-8 BOM`, atau `UTF-8`), mengenkripsi ulang PFN3 + payload secara paralel, menandatangani **`ProtectionCode`**, dan menjalankan **self-verification byte-for-byte**.
* **Batch Decode / Encode**
  * Konversi cepat file tunggal maupun seluruh folder (`UTF-16LE BOM` ↔ `UTF-8` / `UTF-8 BOM`) secara multi-thread sambil **menjaga keutuhan newline internal** (`\r\n` vs *bare* `\n` di dalam nilai string multiline Point Blank).
* **Merge Locale**
  * Menggabungkan tabel string dari `Base .i3Pack` (mis. `Locale_Brazil_String.i3Pack`) dengan `Reference .i3Pack` (mis. `Locale_SEAsia_String.i3Pack`), dilengkapi fallback kamus `PT → EN`, merge INI `ServerChannel.txt`, union karakter `SDFText.txt`, dan tabel statistik per file (`Ref Matched`, `Fallback`, `Kept`, `Size`).
* **Integrity & Auto-Rehash (`Config.i3Pack → FileList.dat`)**
  * Mendekripsi `FileList.dat` dan memindai ribuan file `.i3Pack` (mendukung multi-node `TRN3`, `PFN3`, dan `PFN2`) serta *loose file* di folder game secara paralel dalam hitungan milidetik.
  * Mendeteksi status tiap record (`MATCH`, `MISMATCH`, `MISSING`) dengan filter pencarian cepat.
  * **Backup & Auto-Rehash `Config.i3Pack`** satu klik: membuat backup `Config.i3Pack.bak`, memperbarui seluruh MD5 yang berubah, membungkus ulang `Config.i3Pack`, dan menandatangani `ProtectionCode`-nya agar klien tidak mengalami *force close* / popup *"Game data has been crashed"*.
  * **Sign `.i3Pack` & Cek `ProtectionCode`** untuk satu atau banyak file `.i3Pack` sekaligus.

### 2. Performa Multi-Thread & UX Responsif
* **Parallel File & Chunk Crypto:** Enkripsi/dekripsi multi-file berjalan paralel via `Parallel.For` lintas core CPU, dan file berukuran besar (`>= 4` chunk) otomatis memecah pemrosesan per chunk secara paralel.
* **Pemilih Thread Real-Time:** Tersedia pilihan `Auto (N Threads)` hingga kontrol manual (`1..16 Threads`) di sidebar.
* **UI Anti-Freeze:** Operasi berat berjalan asinkron (`Task.Run`) dengan `CancellationToken` (tombol **Batalkan**), pembaruan progress ter-throttle (`35 ms`), serta laci **Activity Log** berbasis `ConcurrentQueue` + `DispatcherTimer` (`60 ms`).
* **Windows 11 Dark Title Bar:** Terintegrasi dengan Win32 DWM (`DWMWA_USE_IMMUTABLE_DARK_MODE` & `DWMWA_CAPTION_COLOR`).

### 3. CLI Lengkap (`I3PackStringTool`)
Seluruh kemampuan inti juga tersedia melalui antarmuka command-line maupun menu interaktif untuk kebutuhan otomasi skrip dan batch processing.

---

## Struktur Repositori

```text
i3PackStringEditor-LatestVer/
├── i3PackStringEditor-LatestVer.slnx       # Root solution (CLI + GUI)
├── README.md                               # Dokumentasi lengkap
├── .gitignore
├── I3PackStringTool/                       # Proyek CLI (.NET 8 Console)
│   ├── I3PackStringTool.csproj
│   ├── Program.cs                          # CLI & menu interaktif
│   ├── Crypto/
│   │   └── I3PackCrypto.cs                 # BitRotate, Transpose 16x16, HMAC-MD5 ProtectionCode, FileList.dat
│   ├── Format/
│   │   ├── I3PackArchive.cs                # Parser, Unpack, Repack & Self-Verify I3R2
│   │   ├── FileListIntegrity.cs            # Parser, VFS Scanner (PFN2/PFN3) & Auto-Rehash FileList.dat
│   │   └── StringCodec.cs                  # UTF-16LE/UTF-8 Codec & Merge Locale Engine
│   └── Resources/
│       └── i3pack_keys.bin                 # Tabel kunci 12 KB (4096 × 3) tertanam sebagai EmbeddedResource
└── I3PackStringTool.Gui/                   # Proyek GUI WPF (.NET 8 Windows, Single-File Self-Contained)
    ├── I3PackStringTool.Gui.csproj
    ├── App.xaml / App.xaml.cs              # Tema Fluent Dark Slate & custom control styles
    ├── MainWindow.xaml / MainWindow.xaml.cs# 6 Workspace + Drag-Drop + Async Task Runner
    ├── Core/
    │   ├── I3PackCrypto.cs                 # Engine kripto paralel (Span<byte> + Parallel chunk)
    │   ├── I3PackArchive.cs                # Engine arsip paralel + auto-sign + self-verify
    │   ├── FileListIntegrity.cs            # Scanner multi-thread & auto-rehash Config.i3Pack
    │   └── StringCodec.cs                  # Codec string & helper format
    ├── Helpers/
    │   └── DarkTitleBar.cs                 # Win32 DWM Dark Title Bar
    └── Models/
        ├── PackFileViewItem.cs
        ├── MergeStatItem.cs
        └── IntegrityRowItem.cs
```

---

## Cara Menggunakan (Quick Start)

### Opsi A — Langsung Jalankan Single-File `.exe` (Tanpa Instal .NET)
1. Unduh **`I3PackStringTool.Gui.exe`** dari tab **Releases** pada repositori GitHub ini.
2. Jalankan langsung `I3PackStringTool.Gui.exe` (Windows 10/11 x64).
3. *Drag-and-drop* file `.i3Pack` (mis. `Pack\Locale_Brazil_String.i3Pack`) ke jendela aplikasi untuk langsung membuka dan mengedit string.

### Opsi B — Build dari Source Code
**Prasyarat:** .NET 8 SDK (atau .NET 10 SDK yang kompatibel dengan target `net8.0` / `net8.0-windows`) pada Windows x64.

```powershell
# Clone repository via GitHub CLI
gh repo clone hanniehoneys/i3PackStringEditor-LatestVer
cd i3PackStringEditor-LatestVer

# Build seluruh solution (CLI + GUI)
dotnet build i3PackStringEditor-LatestVer.slnx -c Release
```

### Publish Single-File `.exe` Self-Contained (Tanpa Butuh Runtime .NET)
```powershell
dotnet publish I3PackStringTool.Gui/I3PackStringTool.Gui.csproj `
  -c Release `
  -r win-x64 `
  --self-contained true `
  -o publish
```
Hasilnya adalah **1 file executable mandiri**: `publish\I3PackStringTool.Gui.exe` (sudah mencakup runtime .NET 8 + WPF + `i3pack_keys.bin` terkompresi).

---

## Panduan CLI (`I3PackStringTool`)

Jalankan tanpa argumen untuk membuka **menu interaktif**, atau gunakan perintah langsung berikut:

```text
I3PackStringTool list            <input.i3Pack>
I3PackStringTool unpack          <input.i3Pack> <workDir> [--raw-only]
I3PackStringTool decode          <inputFileOrDir> <outputFileOrDir>
I3PackStringTool encode          <inputFileOrDir> <outputFileOrDir> [utf16|utf8|utf8bom]
I3PackStringTool repack          <workDir> <output.i3Pack> [--from-raw]
I3PackStringTool merge           <base.i3Pack> <ref.i3Pack> <output.i3Pack>
I3PackStringTool sign            <fileOrDir.i3Pack>
I3PackStringTool verify-prot     <fileOrDir.i3Pack>
I3PackStringTool scan-filelist   <gameDir> [Config.i3Pack]
I3PackStringTool rehash-filelist <gameDir> [Config.i3Pack]
```

### Contoh Pemakaian CLI

```powershell
# 1. Lihat daftar isi arsip .i3Pack
I3PackStringTool list "D:\PointBlank\Pack\Locale_Brazil_String.i3Pack"

# 2. Unpack + decode seluruh string ke UTF-8
I3PackStringTool unpack "D:\PointBlank\Pack\Locale_Brazil_String.i3Pack" ".\work_string"

# 3. Edit file di .\work_string\decoded\ lalu repack kembali (otomatis encode + sign + self-verify)
I3PackStringTool repack ".\work_string" "D:\PointBlank\Pack\Locale_Brazil_String.i3Pack"

# 4. Merge locale Brazil + SEAsia English menjadi .i3Pack baru yang langsung valid
I3PackStringTool merge "Locale_Brazil_String.i3Pack" "Locale_SEAsia_String.i3Pack" "Locale_Merged.i3Pack"

# 5. Verifikasi dan tandatangani ulang 16-byte ProtectionCode pada .i3Pack
I3PackStringTool verify-prot "D:\PointBlank\Pack\Locale_Brazil_String.i3Pack"
I3PackStringTool sign "D:\PointBlank\Pack\Locale_Brazil_String.i3Pack"

# 6. Scan integritas seluruh record FileList.dat dan auto-rehash Config.i3Pack
I3PackStringTool scan-filelist "D:\PointBlank"
I3PackStringTool rehash-filelist "D:\PointBlank"
```

---

## Panduan Alur Kerja GUI

1. **Edit String Cepat (Tanpa Folder Kerja):**
   * Buka tab **Explorer & Editor** → *drag-and-drop* file `.i3Pack` → pilih file `.txt` di tabel kiri → cari/edit teks di panel kanan → klik **Terapkan Edit** → klik **Simpan & Repack `.i3Pack`**.
2. **Edit Massal / Eksternal (VS Code / Notepad++):**
   * Buka tab **Unpack & Decode** → bongkar `.i3Pack` ke `workDir` → edit file UTF-8 di `workDir\decoded\` → pindah ke tab **Encode & Repack** → pilih `workDir` → klik **Mulai Repack & Verifikasi**.
3. **Atasi Crash / Deteksi Perubahan Hash Setelah Modifikasi Pack:**
   * Buka tab **Integrity & Auto-Rehash** → arahkan ke folder game PB → klik **Scan Integrity (Multi-Thread)** → klik **Backup & Auto-Rehash `Config.i3Pack`** untuk memperbarui MD5 `FileList.dat` + menandatangani ulang `ProtectionCode`.
   * Gunakan tombol **Sign `.i3Pack`...** bila ingin menandatangani ulang file `.i3Pack` tertentu (seperti `Locale_Brazil_String.i3Pack`, `Script.i3Pack`, atau arsip map).

---

## Spesifikasi Teknis Protokol & Kriptografi (PB 3.123+)

Tool ini diimplementasikan berdasarkan analisis biner klien Point Blank 3.123 agar hasil repack 100% kompatibel dengan loader dan sistem integritas game:

| Komponen | Spesifikasi Teknis |
|---|---|
| **Header Arsip** | Format `I3R2` (`dirCount` pada `+0x20`, `dirTableOffset` 64-bit pada `+0x24`, `dirTableSize` 64-bit pada `+0x2C`), node direktori `TRN3`, dan tabel file `PFN3` / `PFN2`. |
| **Tabel Entri `PFN3` & `PFN2`** | Header 8 byte (`PFN3`/`PFN2` + `fileCount`) dienkripsi **Bit-Rotate Left 3 bit** (dekripsi: rotate right 3). Setiap entri berukuran **92 byte** (`64B` nama ASCII + 7×`uint32` metadata packed `size`/`offset`/`flags`). `PFN3` memakai **256-byte 16×16 transpose block cipher** dengan `pfnMask16` (`12 KB` key table `4096 × 3`); `PFN2` memakai **Bit-Rotate 2 bit**. |
| **Enkripsi Payload** | Jika `flags & 0x08000000 != 0`: `mask16 = flags & 0xFFFF`. Bila `mask16 != 0`, payload dienkripsi per chunk `64 KB` (`0x10000`) menggunakan transpose block cipher; bila `mask16 == 0`, payload dienkripsi per chunk `2 KB` (`2048 B`) menggunakan Bit-Rotate 3 bit. |
| **I3R2 `ProtectionCode`** | **HMAC-MD5** 16 byte disimpan pada offset file **`0x3C..0x4B` (`60..75`)** dengan kunci ASCII `"Zepetto Inc."`. Input hash: `UPPER(BaseFileName)` + header `184 B` (offset `4..187` dengan byte `60..75` diisi `0xFF`) + seluruh body file (offset `188..EOF`). |
| **`Config.i3Pack → FileList.dat`** | Seluruh file dienkripsi menggunakan transpose block cipher dengan mask dinamis dari panjang file: `mask16 = (len & 0xFF) \| (((-len & 1) + 1) << 8)` (genap → grup `1`, ganjil → grup `2`). Plaintext terdiri dari header `8 B` (`int32 count`, `uint32 totalSize`) diikuti record `[16B MD5][uint32 flag][uint32 type][uint32 pathLen][ASCII lowercase path + NUL]`. |
| **Preservasi Encoding String** | Deteksi otomatis `UTF-16LE BOM` (`FF FE`), `UTF-8 BOM` (`EF BB BF`), `UTF-8`, dan `Binary`. Saat konversi UTF-8 ↔ UTF-16LE, karakter `\r\n` dan *bare* `\n` di dalam teks multiline dijaga persis agar tidak merusak parser string tabel klien. |

---

## Keamanan & Integritas Data

* **Self-Verification Otomatis:** Setiap proses `Repack` dan `Merge` selalu mendekripsi ulang seluruh file dari `.i3Pack` hasil output dan membandingkannya **byte-for-byte** terhadap payload sumber, sekaligus memverifikasi kecocokan 16-byte **`ProtectionCode`**.
* **Backup Otomatis:** Proses `Auto-Rehash Config.i3Pack` otomatis membuat salinan cadangan `Config.i3Pack.bak` (tidak menimpa backup yang sudah ada) sebelum mengganti file target secara atomik via file sementara `.tmp`.

---

## Lisensi & Catatan

Dibuat untuk keperluan riset format arsip `I3R2` dan pengembangan / lokalisasi private server Point Blank 3.123. Gunakan secara bertanggung jawab pada lingkungan pengembangan Anda sendiri.
