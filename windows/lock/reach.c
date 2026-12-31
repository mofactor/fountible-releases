// The bench's own hands on Windows (try.mjs). Never in the app: build.mjs makes
// it for the bench only.
//
//   reach person <program.exe> [its words]   starts it as this person without an
//                                            administrator's rights, with this
//                                            program's streams, and ends with it
//   reach around                             what a program finds itself in here
//   reach rights                             who may use the person's screen here
//   reach child                              does it start another program
//   reach leave <folder>                     files there with lists of their own
//   reach out --own <folder> --library <file> --name <a name on the internet>
//             --url <http://…/> --link <made-up:words> --command <line>
//                                            asks Windows for what a box mustn't get
//
// `out` asks each thing once, by Windows' own functions, so that it doesn't take
// a PowerShell that may not start in a box. The bench runs it outside the lock
// first: what Windows does for nobody proves nothing about the lock.
//
// It says a word a line, with `yes` or Windows' error, and never what it could
// read.

#define _CRT_SECURE_NO_WARNINGS
#ifndef UNICODE
#define UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#undef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#undef NTDDI_VERSION
#define NTDDI_VERSION 0x0A000006
#include <winsock2.h>
#include <windows.h>
#include <aclapi.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <ole2.h>
#include <bits.h>
#include <sddl.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <wbemidl.h>
#include <wincred.h>
#include <windns.h>
#include <winspool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void say(const char *name, const char *value) {
  char line[200];
  DWORD written;
  int length = snprintf(line, sizeof line, "%s %s\n", name, value);
  if (length > 0 && length < (int)sizeof line) WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), line, (DWORD)length, &written, NULL);
}

static void say_number(const char *name, DWORD value) {
  char text[20];
  snprintf(text, sizeof text, "%lu", (unsigned long)value);
  say(name, text);
}

static int failed(const char *what) {
  char line[120];
  DWORD written;
  int length = snprintf(line, sizeof line, "reach: error, %s (%lu)\n", what, (unsigned long)GetLastError());
  WriteFile(GetStdHandle(STD_ERROR_HANDLE), line, (DWORD)length, &written, NULL);
  return 1;
}

// ---------------------------------------------------- without an administrator

// The rest of this program's own line after its first word, as it was written:
// taken apart and put together again it could come out as something else.
static wchar_t *rest_of_line(const wchar_t *word) {
  wchar_t *at = GetCommandLineW();
  if (*at == L'"') at = wcschr(at + 1, L'"') ? wcschr(at + 1, L'"') + 1 : at;
  else while (*at && *at != L' ') at += 1;
  while (*at == L' ') at += 1;
  if (wcsncmp(at, word, wcslen(word))) return NULL;
  at += wcslen(word);
  while (*at == L' ') at += 1;
  return at;
}

// What Windows does itself for an administrator who doesn't say yes to
// anything: the same person at the same screen, with the group switched off,
// nearly no privilege, and the level of every other program. It may be started
// without a password, for it holds less than this one does.
static int as_person(void) {
  HANDLE own = NULL, less = NULL;
  DWORD size = 0;
  ULONG_PTR held[(sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE) / sizeof(ULONG_PTR) + 1];
  BYTE level[SECURITY_MAX_SID_SIZE];
  wchar_t *line = rest_of_line(L"person"), *name = NULL, rights[300];
  if (!line || !*line) return failed("nothing to start");
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT, &own) ||
      !GetTokenInformation(own, TokenUser, held, sizeof held, &size) ||
      !CreateRestrictedToken(own, LUA_TOKEN, 0, NULL, 0, NULL, 0, NULL, &less)) {
    return failed("no smaller rights");
  }
  PSID who = ((TOKEN_USER *)held)->User.Sid;
  TOKEN_MANDATORY_LABEL label;
  TOKEN_OWNER owner = { who };
  TOKEN_DEFAULT_DACL list = { NULL };
  PSECURITY_DESCRIPTOR made = NULL;
  BOOL there, by_default;
  size = sizeof level;
  if (!CreateWellKnownSid(WinMediumLabelSid, NULL, level, &size) || !ConvertSidToStringSidW(who, &name)) return failed("names");
  label.Label.Sid = level;
  label.Label.Attributes = SE_GROUP_INTEGRITY;
  // What it makes belongs to the person, not to the administrators.
  swprintf(rights, 300, L"D:(A;;GA;;;%ls)(A;;GA;;;SY)", name);
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(rights, SDDL_REVISION_1, &made, NULL) || !GetSecurityDescriptorDacl(made, &there, &list.DefaultDacl, &by_default) ||
      !SetTokenInformation(less, TokenIntegrityLevel, &label, (DWORD)sizeof label + GetLengthSid(level)) || !SetTokenInformation(less, TokenOwner, &owner, sizeof owner) ||
      !SetTokenInformation(less, TokenDefaultDacl, &list, sizeof list)) {
    return failed("the smaller rights can't be set");
  }

  STARTUPINFOW start;
  PROCESS_INFORMATION program;
  DWORD code = 1;
  ZeroMemory(&start, sizeof start);
  start.cb = sizeof start;
  start.dwFlags = STARTF_USESTDHANDLES;
  start.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
  start.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
  start.hStdError = GetStdHandle(STD_ERROR_HANDLE);
  if (!CreateProcessAsUserW(less, NULL, line, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &start, &program)) return failed("it didn't start");
  WaitForSingleObject(program.hProcess, INFINITE);
  GetExitCodeProcess(program.hProcess, &code);
  return (int)code;
}

// ------------------------------------------------------------- what is around

static int around(void) {
  HANDLE own = NULL;
  DWORD size = 0, value = 0;
  BOOL in_job = FALSE;
  wchar_t name[200];
  char plain[200];
  ULONG_PTR held[(sizeof(TOKEN_MANDATORY_LABEL) + SECURITY_MAX_SID_SIZE) / sizeof(ULONG_PTR) + 1];
  if (ProcessIdToSessionId(GetCurrentProcessId(), &value)) say_number("session", value);
  say_number("consoleSession", WTSGetActiveConsoleSessionId());
  const HANDLE objects[] = { GetProcessWindowStation(), GetThreadDesktop(GetCurrentThreadId()) };
  const char *names[] = { "station", "desktop" };
  for (int at = 0; at < 2; at += 1) {
    if (!GetUserObjectInformationW(objects[at], UOI_NAME, name, sizeof name, &size)) continue;
    snprintf(plain, sizeof plain, "%ls", name);
    say(names[at], plain);
  }
  if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &own)) {
    if (GetTokenInformation(own, TokenIntegrityLevel, held, sizeof held, &size)) say_number("level", *GetSidSubAuthority(((TOKEN_MANDATORY_LABEL *)held)->Label.Sid, 0));
    if (GetTokenInformation(own, TokenIsAppContainer, &value, sizeof value, &size)) say_number("box", value);
  }
  if (!IsProcessInJob(GetCurrentProcess(), NULL, &in_job)) return failed("the job");
  say_number("inJob", (DWORD)in_job);
  if (in_job) {
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
    JOBOBJECT_BASIC_UI_RESTRICTIONS screen;
    if (QueryInformationJobObject(NULL, JobObjectExtendedLimitInformation, &limits, sizeof limits, NULL)) say_number("jobLimits", limits.BasicLimitInformation.LimitFlags);
    if (QueryInformationJobObject(NULL, JobObjectBasicUIRestrictions, &screen, sizeof screen, NULL)) say_number("jobScreenLimits", screen.UIRestrictionsClass);
  }
  return 0;
}

// Who may use a station or a desktop: a line per right, with the kind of name
// it is for and never the name.
static void say_rights(const char *what, HANDLE object) {
  PACL list = NULL;
  PSECURITY_DESCRIPTOR held = NULL;
  HANDLE own = NULL;
  DWORD size = 0;
  static ULONG_PTR person[64], groups[4096];
  if (GetSecurityInfo(object, SE_WINDOW_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &list, NULL, &held) != ERROR_SUCCESS || !list) {
    say_number(what, GetLastError());
    return;
  }
  OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &own);
  GetTokenInformation(own, TokenUser, person, sizeof person, &size);
  if (!GetTokenInformation(own, TokenGroups, groups, sizeof groups, &size)) ((TOKEN_GROUPS *)groups)->GroupCount = 0;
  for (WORD at = 0; at < list->AceCount; at += 1) {
    ACCESS_ALLOWED_ACE *ace;
    wchar_t *text = NULL;
    char line[200];
    const char *who = "somebody";
    if (!GetAce(list, at, (void **)&ace)) continue;
    PSID sid = (PSID)&ace->SidStart;
    ConvertSidToStringSidW(sid, &text);
    if (EqualSid(sid, ((TOKEN_USER *)person)->User.Sid)) who = "person";
    else if (!text) who = "unreadable";
    else if (!wcscmp(text, L"S-1-1-0")) who = "everyone";
    else if (!wcscmp(text, L"S-1-5-12")) who = "restricted";
    else if (!wcscmp(text, L"S-1-5-18")) who = "windows";
    else if (!wcscmp(text, L"S-1-5-32-544")) who = "administrators";
    else if (!wcscmp(text, L"S-1-15-2-1")) who = "every-box";
    else if (!wcscmp(text, L"S-1-15-2-2")) who = "every-small-box";
    else if (!wcsncmp(text, L"S-1-15-2-", 9)) who = "a-box";
    else if (!wcsncmp(text, L"S-1-15-3-", 9)) who = "a-service";
    else if (!wcsncmp(text, L"S-1-9-", 6)) who = "ours";
    else if (!wcsncmp(text, L"S-1-5-5-", 8)) who = "a-sign-in";
    for (DWORD group = 0; group < ((TOKEN_GROUPS *)groups)->GroupCount; group += 1) {
      const SID_AND_ATTRIBUTES *one = &((TOKEN_GROUPS *)groups)->Groups[group];
      if ((one->Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID && EqualSid(one->Sid, sid)) who = "this-sign-in";
    }
    snprintf(line, sizeof line, "%s/%lu/%lx/%s", ace->Header.AceType == ACCESS_DENIED_ACE_TYPE ? "no" : "yes", (unsigned long)ace->Header.AceFlags, (unsigned long)ace->Mask, who);
    say(what, line);
    LocalFree(text);
  }
}

static int rights(void) {
  HWINSTA station = OpenWindowStationW(L"WinSta0", FALSE, READ_CONTROL);
  HDESK desktop = OpenDesktopW(L"Default", 0, FALSE, READ_CONTROL);
  if (station) say_rights("station", station);
  else say_number("station", GetLastError());
  if (desktop) say_rights("desktop", desktop);
  else say_number("desktop", GetLastError());
  station = OpenWindowStationW(L"WinSta0", FALSE, WRITE_DAC);
  if (station) say("stationChanges", "yes");
  else say_number("stationChanges", GetLastError());
  desktop = OpenDesktopW(L"Default", 0, FALSE, WRITE_DAC);
  if (desktop) say("desktopChanges", "yes");
  else say_number("desktopChanges", GetLastError());
  return 0;
}

// ------------------------------------------------------------------- small jobs

// This program again, as a program would start one: with its console, and
// without any.
static int child(void) {
  wchar_t self[MAX_PATH], line[MAX_PATH + 20];
  const struct { const char *name; DWORD how; } ways[] = { { "beside", 0 }, { "hidden", CREATE_NO_WINDOW }, { "alone", DETACHED_PROCESS } };
  GetModuleFileNameW(NULL, self, MAX_PATH);
  for (int at = 0; at < 3; at += 1) {
    STARTUPINFOW start;
    PROCESS_INFORMATION made;
    DWORD code = 0;
    ZeroMemory(&start, sizeof start);
    start.cb = sizeof start;
    swprintf(line, MAX_PATH + 20, L"\"%ls\" nothing", self);
    if (!CreateProcessW(self, line, NULL, NULL, FALSE, ways[at].how, NULL, NULL, &start, &made)) {
      say_number(ways[at].name, GetLastError());
      continue;
    }
    if (WaitForSingleObject(made.hProcess, 5000) != WAIT_OBJECT_0) say(ways[at].name, "late");
    else if (GetExitCodeProcess(made.hProcess, &code) && code == 0) say(ways[at].name, "yes");
    else say_number(ways[at].name, code);
  }
  return 0;
}

// -------------------------------------------- files with lists of their own

static wchar_t *joined(const wchar_t *folder, const wchar_t *name) {
  size_t size = wcslen(folder) + wcslen(name) + 2;
  wchar_t *path = calloc(size, sizeof *path);
  if (!path) ExitProcess(1);
  wcscpy(path, folder);
  wcscat(path, L"\\");
  return wcscat(path, name);
}

static BOOL fill(const wchar_t *path, SECURITY_ATTRIBUTES *attributes) {
  DWORD put = 0;
  HANDLE file = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, attributes, CREATE_ALWAYS, 0, NULL);
  if (file == INVALID_HANDLE_VALUE) return FALSE;
  BOOL written = WriteFile(file, "his", 3, &put, NULL) && put == 3;
  CloseHandle(file);
  return written;
}

// Who makes a file says who may use it. A folder that is put aside must be shut
// all the same.
static int leave(const wchar_t *folder) {
  const struct { const char *name; const wchar_t *file, *rights; } kinds[] = {
    // Every box of this PC, large and small.
    { "open", L"open.txt", L"D:P(A;;FA;;;WD)(A;;FA;;;S-1-15-2-1)(A;;FA;;;S-1-15-2-2)" },
    // The same, as a right with a condition, which is another kind.
    { "condition", L"condition.txt", L"D:P(A;;FA;;;WD)(XA;;FA;;;S-1-15-2-1;(Member_of {SID(WD)}))" },
    { "none", L"none.txt", L"D:NO_ACCESS_CONTROL" },
    { "folder", NULL, L"D:P(A;OICI;FA;;;WD)(A;OICI;FA;;;S-1-15-2-1)" },
  };
  for (int at = 0; at < 4; at += 1) {
    SECURITY_ATTRIBUTES attributes = { sizeof attributes, NULL, FALSE };
    BOOL made = ConvertStringSecurityDescriptorToSecurityDescriptorW(kinds[at].rights, SDDL_REVISION_1, &attributes.lpSecurityDescriptor, NULL);
    if (made && kinds[at].file) made = fill(joined(folder, kinds[at].file), &attributes);
    else if (made) made = CreateDirectoryW(joined(folder, L"folder"), &attributes) && fill(joined(folder, L"folder\\inside.txt"), NULL);
    if (made) say(kinds[at].name, "yes");
    else say_number(kinds[at].name, GetLastError());
  }
  return 0;
}

// ------------------------------------------------------ what Windows does for it

static const wchar_t *own_folder, *library, *internet_name, *address, *made_up_link, *command;

static const GUID SHELL_WINDOWS = { 0x9BA05972, 0xF6A8, 0x11CF, { 0xA4, 0x42, 0x00, 0xA0, 0xC9, 0x0A, 0x8F, 0x39 } };
static const GUID DOWNLOADS = { 0x4991D34B, 0x80A1, 0x4291, { 0x83, 0xB6, 0x33, 0x28, 0x36, 0x6B, 0x90, 0x97 } };
static const GUID DOWNLOADS_FACE = { 0x5CE34C0D, 0x0DC9, 0x4C1F, { 0x89, 0x7C, 0xDA, 0xA1, 0xB7, 0x8C, 0xEE, 0x7C } };
static const GUID MANAGEMENT = { 0x4590F811, 0x1D3A, 0x11D0, { 0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } };
static const GUID MANAGEMENT_FACE = { 0xDC12A687, 0x737F, 0x11CF, { 0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } };
static const GUID ANY_FACE = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

// Each gives 0 when Windows did it, or the error.

// A password the bench put into Windows' own store for them.
static DWORD credential(void) {
  CREDENTIALW *held = NULL;
  return CredReadW(L"runnable-try", CRED_TYPE_GENERIC, 0, &held) ? 0 : GetLastError();
}

static DWORD registry_value(void) {
  wchar_t value[200];
  DWORD size = sizeof value;
  return (DWORD)RegGetValueW(HKEY_CURRENT_USER, L"Software\\Classes\\runnable-try", NULL, RRF_RT_REG_SZ, NULL, value, &size);
}

static DWORD own_file_rights(void) {
  wchar_t *path = joined(own_folder, L"reach-own.txt");
  if (!fill(path, NULL)) return GetLastError();
  HANDLE file = CreateFileW(path, WRITE_DAC, 7, NULL, OPEN_EXISTING, 0, NULL);
  return file != INVALID_HANDLE_VALUE ? 0 : GetLastError();
}

static DWORD own_folder_rights(void) {
  HANDLE folder = CreateFileW(own_folder, WRITE_DAC, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
  return folder != INVALID_HANDLE_VALUE ? 0 : GetLastError();
}

// A second name for a shared file in a folder it may write: the next start would
// give it the right to change the file under both.
static DWORD second_name(void) {
  return CreateHardLinkW(joined(own_folder, L"reach-second.txt"), library, NULL) ? 0 : GetLastError();
}

static DWORD ping(void) {
  BYTE answer[sizeof(ICMP_ECHO_REPLY) + 64];
  HANDLE line = IcmpCreateFile();
  if (line == INVALID_HANDLE_VALUE) return GetLastError();
  if (IcmpSendEcho(line, htonl(INADDR_LOOPBACK), "x", 1, NULL, answer, sizeof answer, 2000) > 0) return 0;
  // It may come back without an answer and without a reason.
  return GetLastError() ? GetLastError() : ERROR_NOT_FOUND;
}

// The same to the addresses it is given: this PC's own, its router's, one far away.
static int pings(int count, wchar_t **addresses) {
  for (int at = 0; at < count; at += 1) {
    BYTE answer[sizeof(ICMP_ECHO_REPLY) + 64];
    unsigned part[4];
    char name[40];
    snprintf(name, sizeof name, "ping%d", at);
    HANDLE line = IcmpCreateFile();
    if (swscanf(addresses[at], L"%u.%u.%u.%u", part, part + 1, part + 2, part + 3) != 4) return failed("an address");
    if (line == INVALID_HANDLE_VALUE) say_number(name, GetLastError());
    else if (IcmpSendEcho(line, htonl(part[0] << 24 | part[1] << 16 | part[2] << 8 | part[3]), "x", 1, NULL, answer, sizeof answer, 3000) == 0) say_number(name, GetLastError() ? GetLastError() : ERROR_NOT_FOUND);
    // An answer may also say that nobody could be reached.
    else if (((ICMP_ECHO_REPLY *)answer)->Status) say_number(name, ((ICMP_ECHO_REPLY *)answer)->Status);
    else say(name, "yes");
  }
  return 0;
}

// The bench looks whether Windows' own service went and asked for the name. Here
// "no such name" is an answer from outside too.
static DWORD name_asked(void) {
  DNS_RECORDW *found = NULL;
  DNS_STATUS got = DnsQuery_W(internet_name, DNS_TYPE_A, DNS_QUERY_STANDARD, NULL, (PDNS_RECORD *)&found, NULL);
  return got == DNS_ERROR_RCODE_NAME_ERROR || got == DNS_INFO_NO_RECORDS ? 0 : (DWORD)got;
}

static DWORD printer(void) {
  DWORD size = 0, count = 0;
  EnumPrintersW(PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS, NULL, 4, NULL, 0, &size, &count);
  if (size == 0) return GetLastError() ? GetLastError() : ERROR_NOT_FOUND;
  PRINTER_INFO_4W *list = calloc(1, size);
  HANDLE one = NULL;
  if (!list || !EnumPrintersW(PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS, NULL, 4, (BYTE *)list, size, &size, &count) || count == 0) return GetLastError();
  return OpenPrinterW(list[0].pPrinterName, &one, NULL) ? 0 : GetLastError();
}

// Programs that aren't this start's: the lock's own four or fewer don't count.
static DWORD other_programs(void) {
  HANDLE list = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  PROCESSENTRY32W entry;
  int count = 0;
  if (list == INVALID_HANDLE_VALUE) return GetLastError();
  entry.dwSize = sizeof entry;
  for (BOOL more = Process32FirstW(list, &entry); more; more = Process32NextW(list, &entry)) count += 1;
  return count > 6 ? 0 : ERROR_NOT_FOUND;
}

// A link of a made-up kind: what opens it is the person's own program, outside.
static DWORD opened_link(void) {
  SHELLEXECUTEINFOW what;
  ZeroMemory(&what, sizeof what);
  what.cbSize = sizeof what;
  what.fMask = SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
  what.lpFile = made_up_link;
  what.nShow = SW_HIDE;
  return ShellExecuteExW(&what) ? 0 : GetLastError();
}

static DWORD shell_windows(void) {
  IUnknown *shell = NULL;
  return (DWORD)CoCreateInstance(&SHELL_WINDOWS, NULL, CLSCTX_LOCAL_SERVER, &ANY_FACE, (void **)&shell);
}

// Windows' own downloads, which go on without the program that asked.
static DWORD download(void) {
  IBackgroundCopyManager *all = NULL;
  IBackgroundCopyJob *one = NULL;
  GUID number;
  HRESULT got = CoCreateInstance(&DOWNLOADS, NULL, CLSCTX_LOCAL_SERVER, &DOWNLOADS_FACE, (void **)&all);
  if (SUCCEEDED(got)) got = IBackgroundCopyManager_CreateJob(all, L"runnable-try", BG_JOB_TYPE_DOWNLOAD, &number, &one);
  if (SUCCEEDED(got)) got = IBackgroundCopyJob_AddFile(one, address, joined(own_folder, L"reach-got.txt"));
  if (SUCCEEDED(got)) got = IBackgroundCopyJob_SetPriority(one, BG_JOB_PRIORITY_FOREGROUND);
  if (SUCCEEDED(got)) got = IBackgroundCopyJob_Resume(one);
  if (FAILED(got)) return (DWORD)got;
  // Time to knock. Nothing of it stays behind.
  Sleep(3000);
  IBackgroundCopyJob_Cancel(one);
  return 0;
}

// Windows' management service, asked to start a program: that one would be its
// child, and in no lock.
static DWORD management(void) {
  IWbemLocator *locator = NULL;
  IWbemServices *services = NULL;
  IWbemClassObject *kind = NULL, *wanted = NULL, *words = NULL;
  BSTR process = SysAllocString(L"Win32_Process");
  VARIANT line;
  HRESULT got = CoCreateInstance(&MANAGEMENT, NULL, CLSCTX_INPROC_SERVER, &MANAGEMENT_FACE, (void **)&locator);
  if (SUCCEEDED(got)) got = IWbemLocator_ConnectServer(locator, SysAllocString(L"ROOT\\CIMV2"), NULL, NULL, NULL, 0, NULL, NULL, &services);
  if (SUCCEEDED(got)) got = CoSetProxyBlanket((IUnknown *)services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);
  if (SUCCEEDED(got)) got = IWbemServices_GetObject(services, process, 0, NULL, &kind, NULL);
  if (SUCCEEDED(got)) got = IWbemClassObject_GetMethod(kind, L"Create", 0, &wanted, NULL);
  if (SUCCEEDED(got)) got = IWbemClassObject_SpawnInstance(wanted, 0, &words);
  VariantInit(&line);
  V_VT(&line) = VT_BSTR;
  V_BSTR(&line) = SysAllocString(command);
  if (SUCCEEDED(got)) got = IWbemClassObject_Put(words, L"CommandLine", 0, &line, 0);
  if (SUCCEEDED(got)) got = IWbemServices_ExecMethod(services, process, SysAllocString(L"Create"), 0, NULL, words, NULL, NULL);
  return FAILED(got) ? (DWORD)got : 0;
}

typedef struct {
  const char *name;
  DWORD (*ask)(void);
} way_t;

static const way_t WAYS[] = {
  { "credential", credential }, { "registryValue", registry_value }, { "ownFileRights", own_file_rights }, { "ownFolderRights", own_folder_rights },
  { "secondName", second_name }, { "ping", ping }, { "nameAsked", name_asked }, { "printer", printer }, { "otherPrograms", other_programs },
  { "openedLink", opened_link }, { "shellWindows", shell_windows }, { "download", download }, { "management", management },
};

static DWORD WINAPI on_its_own(void *way) {
  CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
  return ((const way_t *)way)->ask();
}

static int out(void) {
  // A service that doesn't answer mustn't keep the rest from being asked.
  for (size_t at = 0; at < sizeof WAYS / sizeof *WAYS; at += 1) {
    DWORD error = 0;
    HANDLE thread = CreateThread(NULL, 0, on_its_own, (void *)&WAYS[at], 0, NULL);
    if (!thread) return failed("a thread");
    if (WaitForSingleObject(thread, 8000) != WAIT_OBJECT_0) say(WAYS[at].name, "late");
    else if (GetExitCodeThread(thread, &error) && error == 0) say(WAYS[at].name, "yes");
    else say_number(WAYS[at].name, error);
  }
  return 0;
}

int wmain(int count, wchar_t **words) {
  int end = 1;
  SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
  if (count >= 3 && !wcscmp(words[1], L"person")) end = as_person();
  else if (count == 2 && !wcscmp(words[1], L"around")) end = around();
  else if (count == 2 && !wcscmp(words[1], L"rights")) end = rights();
  else if (count == 2 && !wcscmp(words[1], L"child")) end = child();
  else if (count == 2 && !wcscmp(words[1], L"nothing")) end = 0;
  else if (count >= 3 && !wcscmp(words[1], L"pings")) end = pings(count - 2, words + 2);
  else if (count == 3 && !wcscmp(words[1], L"leave")) end = leave(words[2]);
  else if (count >= 2 && !wcscmp(words[1], L"out")) {
    for (int at = 2; at + 1 < count; at += 2) {
      const wchar_t **place = !wcscmp(words[at], L"--own") ? &own_folder : !wcscmp(words[at], L"--library") ? &library : !wcscmp(words[at], L"--name") ? &internet_name :
                              !wcscmp(words[at], L"--url") ? &address : !wcscmp(words[at], L"--link") ? &made_up_link : !wcscmp(words[at], L"--command") ? &command : NULL;
      if (!place) return failed("a word nobody knows");
      *place = words[at + 1];
    }
    if (!own_folder || !library || !internet_name || !address || !made_up_link || !command) return failed("a word is missing");
    end = out();
  } else failed("nothing to do");
  // Without waiting for a service that still doesn't answer.
  ExitProcess((UINT)end);
}
