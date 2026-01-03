# RansomWare_Simulation

### Overview

This project serves as an Windows ransomware simulation framework developed for penetration testing, adversary emulation, and defensive research. It is mostly based on techniques from [MalDev Academy's Ransomware course](https://maldevacademy.com/ransomware-course). It demonstrates advanced techniques such as dynamic API resolution, PEB traversal, IAT parsing, multi-threaded file processing with custom thread pools, and AES-GCM encryption with RSA key wrapping.

The goal of the project is to accurately replicate core ransomware behaviors at a technical level in order to:

- Evaluate endpoint detection and response (EDR) capabilities
- Study Windows internals abused by modern ransomware families
- Assess organizational readiness against file-encryption attacks
- Improve blue-team detection, response, and recovery playbooks


---
⚠️ DISCLAIMER: This is a **research/educational tool only**. For authorized penetration testing, red team exercises, or simulation. Do not use on production systems or without explicit authorization.

---

#### Defensive Research Applications

The project has been used to test EDR detection of:

- High-volume file I/O
- Cryptographic API usage
- Thread pool behavior
- Dynamic API resolution
- Evaluate alerting latency during encryption phases
- Measure blast radius under different partial-encryption strategies
- Validate backup and recovery procedures
- Train incident responders on ransomware containment

#### Safety Controls

The project is designed for controlled execution only:

- No persistence mechanisms
- No network communication
- No self-propagation
- No privilege escalation
- No ransom or extortion logic
- Execution limited to test environments by configuration

---


### Key Features


1. **Dynamic API Resolution**
Custom implementations of `GetProcAddress`, `GetModuleHandle`, and `LoadLibraryA`
PEB traversal and IAT parsing for stealthy API resolution
Zero reliance on static imports

2. **Comprehensive Drive Enumeration**
Scans all logical drives (fixed and removable/USB)
Recursive directory crawling across entire filesystems
Performance-optimized with hash tables for extension/directory filtering

3. **Dual Thread Pool Architecture**

```bash
┌─────────────────┐     ┌──────────────┐    ┌─────────────────┐
│ File Enum Pool  │───▶│ Work Queue   │───▶│ Encryption Pool │
│ (Recursive)     │     │(Synchronized)│    │ (AES-GCM)       │
└─────────────────┘     └──────────────┘    └─────────────────┘
```

The application uses two independent private thread pools:

Enumeration Pool
- Responsible for directory traversal and file discovery
- Pushes discovered work items into a shared queue

Encryption Pool
- Consumes file work items from the queue
- Performs cryptographic processing

A synchronized producer–consumer queue is used to decouple discovery from processing, improving scalability and responsiveness.



4. **Cryptographic Processing Pipeline**

For each eligible file:
- A unique AES key and initialization vector (IV) are generated
- Files are processed in chunks to support large file sizes
Encryption behavior is size-aware:
- Smaller files may be fully encrypted
- Larger files may be partially encrypted based on configurable thresholds
- AES-GCM mode is used to provide confidentiality and integrity
- A derived IV is used per chunk while maintaining a single file-level key
- AES Key is RSA Encrypted before storage
Footer format: {AES_KEY_RSA | IV | ORIG_EXT | MODE | SIGNATURE}

5. **Performance Optimizations**

Hash table-based extension/directory skip lists (O(1) lookups).
Configurable encryption thresholds for large files.
Parallel processing scales with CPU cores.

---

### Architecture Diagram


    A [PEB Traversal -> API Resolution] --> B[Drive Enumeration]
    B --> C[Hash Tables:Extensions/Dirs Filter]
    C --> D[Enum Thread Pool:Recursive Crawl]
    D --> E[Synchronized Queue]
    E --> F[Encrypt Thread Pool]
    F --> G[AES-GCM Chunk Encrypt:RSA Key Wrap]
    G --> H[File Footer Write]


### Build & Usage

#### Prerequisites

- Windows 10/11 (x64)
- Visual Studio 2022 with Windows SDK
- Administrator privileges for full drive access

#### Configuration

The main configuration file is: `globals.h`

- Encryption/Decryption logic is controlled via the `ENCRYPT_LOGIN` definition.

```C++
#define ENCRYPT_LOGIC					// encrypt files by default
```

- Debug messages can be suppressed by commentin out the `DEBUG` definition.

```C++
// debug output
#define DEBUG
```

- File footer information can be changed as desired

```C++
#define FILE_EXT_MAX_LEN 0x08           // 8 bytes
#define FILE_ENC_SIGNATURE 0x46434E45	// FCNE
#define PARTIAL_ENC_SIGNATURE 0x4550	// PE
#define FULL_ENC_SIGNATURE 0x4546		// FE
#define FULL_ENC_THRESHOLD 52525952     // 52MB, treshold for full encryption
#define PARTIAL_ENC_PERCENTAGE 30		// if partial encryption, only the specified percentage will be encrypted
```

- File processing chunk size (in bytes) is controlled by the `CHUNK_SIZE` definition, it should always be multiple of 16

```C++
#define CHUNK_SIZE 1048576				// 1MB
```

- Extension that will be added to encrypted files can also be changes, (this needs to be reflected in decryption)

```C++
#define ENCRYPTED_EXTENSION L".mdacrypt"				// Extension that will be added to encrypted files
```

- Thread pool parameters can be configured as well

```C++
#define MAX_THREAD_COUNT 15
#define MIN_THREAD_COUNT 5
#define ENC_QUEUE_CAPACITY 30			// Capacity for the encryption work queue
```

- Flag to indicate if shadow copies should also be deleted

```C++
// Should we also delete shadow copies
#define SHADOW_COPY_DELETE
```

- Finally different evasion options can be enabled or disabled

```C++
// Evasion related
#define SELF_DELETE						// Self delete the binary after run
```

Inside the `main.cpp` file the two hash tables can be found and changed. The main hash table is used to store the file extensions of files that will be targeted or ignored (TODO). The second one is used for directories that will be skipped from the enumeration phase.

```C++
    // File extension hash array
    ULONG hashArray[] = {
        CRC32B_W((LPWSTR)L"mldev", FALSE),
        //CRC32B_W((LPWSTR)L"mdacrypt", FALSE)      // For decryption
    };

        // Directory blacklist, those will be skipped from enumeration
    ULONG blackList[] = {
        CRC32B_W((LPWSTR)L"Program Files (x86)", TRUE),
        CRC32B_W((LPWSTR)L"$Recycle.Bin", TRUE),
        CRC32B_W((LPWSTR)L"All Users", TRUE),
        CRC32B_W((LPWSTR)L"Public", TRUE),
        CRC32B_W((LPWSTR)L"Program Files", TRUE),
        CRC32B_W((LPWSTR)L"Tools", TRUE),
    };
```

At the moment for testing both the public and private RSA key bytes are hardcoded in the `globals.cpp` file.

```C++
static const unsigned char publicKey[283] = {
    0x52, 0x53, 0x41, 0x31, 0x00, 0x08, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00 };

static const unsigned char privateKey[1179] = {
    0x52, 0x53, 0x41, 0x33, 0x00, 0x08, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00 };
```


---

### TODO

- Add support for toggling in-place vs file-recreate encryption. At the moment the original file is encrypted in-place.
- Combine the AES key and AES IV and RSA encrypt the two.
- Add additional anti-analysis techniques
- Add support for forced file encryption
- Extend the shadow copies deletion logic to also clear restore points
