/* Harmless PE fixture for rte's binary viewer.
 * It only *imports* APIs that capability rules look for; the calls sit behind a
 * branch that never runs, so the program just exits. Build: ./build-fixtures.sh */
typedef void *HANDLE;
typedef unsigned long DWORD;
__declspec(dllimport) void *__stdcall VirtualAllocEx(HANDLE, void *, unsigned long long, DWORD, DWORD);
__declspec(dllimport) int __stdcall WriteProcessMemory(HANDLE, void *, const void *, unsigned long long, unsigned long long *);
__declspec(dllimport) HANDLE __stdcall CreateRemoteThread(HANDLE, void *, unsigned long long, void *, void *, DWORD, DWORD *);
__declspec(dllimport) int __stdcall IsDebuggerPresent(void);
__declspec(dllimport) void __stdcall ExitProcess(unsigned int);
__declspec(dllimport) void *__stdcall InternetOpenA(const char *, DWORD, const char *, const char *, DWORD);

static const char url[] = "http://203.0.113.7/payload.bin";
static const char key[] = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";

void start(void) {
    volatile int never = 0;
    if (never) {
        void *p = VirtualAllocEx(0, 0, 4096, 0x3000, 0x40);
        WriteProcessMemory(0, p, url, sizeof url, 0);
        CreateRemoteThread(0, 0, 0, p, (void *)key, 0, 0);
        InternetOpenA(url, 0, 0, 0, 0);
        if (IsDebuggerPresent()) ExitProcess(1);
    }
    ExitProcess(0);
}
