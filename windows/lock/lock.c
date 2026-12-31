// The Windows lock on what Bro runs for a runnable (contracts 35 and 37), and
// the one program that starts anything inside it.
//
// A runnable's programs are written by an AI that also reads what other people
// wrote, so none of them runs with the person's own rights. On a Mac the
// system's `sandbox-exec` does that. Windows ships no such program, only the
// parts, so this puts them together:
//
//   - an AppContainer, Windows' own box for Store apps, with no capability: no
//     network, and no file or key whose list of rights doesn't name the box
//   - rights for that box on the folders it is told, and on nothing else
//   - a job, which ends every program in it when this one ends, however it ends
//   - a desktop of its own, so the person's screen isn't there to look at, and
//     a refusal for the box on the one the person uses
//
// No step asks for an administrator. Every step that fails ends in an error,
// never in a start without the lock, and before the program's first
// instruction runs, its own token is tried on the person's folder, on their
// desktop and on every disk (`prove`). There is no way to ask for less of it.
//
//   lock run --name <box> [folders] -- <program.exe> [its words]
//   lock grant --name <box> [folders]     the rights alone, ahead of a start;
//                                         every file again, not the folder only
//   lock take --name <box> [folders]      the rights taken back, any box's: a
//                                         folder that is renamed would keep them
//   lock probe …, lock linger <file>      the self-test, inside the lock
//
//   --write <folder>   read and written, by this box
//   --once <folder>    the same, and taken back after the end
//   --read <folder>    read by this box; every file is given the right anew
//   --share <folder>   read by any box: the Node, the libraries
//
// The end is the program's own exit code. The lock's own faults are the codes
// below, with one line on stderr that names the step and Windows' error, never
// a path.
//
// Win32 only, one file, made by windows/lock/build.mjs. Built with LOCK_BENCH
// it also takes `--skip`, for try.mjs to see what each part is for; the
// program that ships doesn't know that word.

#define _CRT_SECURE_NO_WARNINGS
#include <stddef.h>
#include <wchar.h>

// ------------------------------------------------------------------ the words

// One word of a command line, written the way CommandLineToArgvW and the C
// runtime read it back: quoted, with each backslash before a quote doubled.
// `out` may be NULL to count only. Returns how many letters it takes.
static size_t quote(const wchar_t *word, wchar_t *out) {
  size_t length = 0;
  size_t slashes = 0;
#define PUT(letter) do { if (out) out[length] = (letter); length += 1; } while (0)
  if (word[0] != 0 && !wcspbrk(word, L" \t\n\v\"")) {
    for (; *word; word += 1) PUT(*word);
    return length;
  }
  PUT(L'"');
  for (; *word; word += 1) {
    if (*word == L'\\') {
      slashes += 1;
      continue;
    }
    for (size_t at = 0; at < (*word == L'"' ? slashes * 2 + 1 : slashes); at += 1) PUT(L'\\');
    slashes = 0;
    PUT(*word);
  }
  for (size_t at = 0; at < slashes * 2; at += 1) PUT(L'\\');
  PUT(L'"');
#undef PUT
  return length;
}

#ifdef LOCK_QUOTE_ONLY
// For the test, which runs on any machine: the words come in as they are, one
// letter a byte, and the line they make goes out.
#include <stdio.h>
#include <stdlib.h>
int main(int count, char **words) {
  for (int at = 1; at < count; at += 1) {
    size_t length = 0;
    while (words[at][length]) length += 1;
    wchar_t *word = calloc(length + 1, sizeof *word);
    for (size_t letter = 0; letter < length; letter += 1) word[letter] = (unsigned char)words[at][letter];
    size_t size = quote(word, NULL);
    wchar_t *line = calloc(size + 1, sizeof *line);
    if (quote(word, line) != size) return 1;
    if (at > 1) putchar(' ');
    for (size_t letter = 0; letter < size; letter += 1) putchar((int)line[letter]);
  }
  return 0;
}
#else

#ifndef UNICODE
#define UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#undef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#undef NTDDI_VERSION
#define NTDDI_VERSION 0x0A000006
#include <winsock2.h>
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <tlhelp32.h>
#include <userenv.h>
#include <stdio.h>
#include <string.h>

#ifndef PROC_THREAD_ATTRIBUTE_JOB_LIST
#define PROC_THREAD_ATTRIBUTE_JOB_LIST ProcThreadAttributeValue(13, FALSE, TRUE, FALSE)
#endif

// ----------------------------------------------------------------- the faults

enum fault {
  FAULT_WORDS = 0x4C4B0001,  // the words it was started with
  FAULT_APP,                 // who started it can't be watched
  FAULT_BOX,                 // no AppContainer
  FAULT_RIGHTS,              // a folder's rights
  FAULT_JOB,                 // no job, or not all of its limits
  FAULT_DESKTOP,             // no desktop of its own, or the person's is open
  FAULT_START,               // Windows didn't start the program
  FAULT_SHUT,                // it started, and isn't in the lock
  FAULT_DISK,                // a disk is open to it: one without rights of its own
  FAULT_GONE,                // the app went away
  FAULT_MEMORY,
};

static void say(const char *text, size_t length, DWORD where) {
  DWORD written;
  HANDLE out = GetStdHandle(where);
  if (out && out != INVALID_HANDLE_VALUE) WriteFile(out, text, (DWORD)length, &written, NULL);
}

// The end, and with it the end of the job and of everything in it.
__declspec(noreturn) static void fail(enum fault fault, const char *what, DWORD error) {
  char line[200];
  RevertToSelf();
  int length = snprintf(line, sizeof line, "lock: %s (%lu)\n", what, (unsigned long)error);
  if (length > 0) say(line, (size_t)length, STD_ERROR_HANDLE);
  ExitProcess(fault);
}

static void *room(size_t bytes) {
  void *made = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, bytes);
  if (!made) fail(FAULT_MEMORY, "memory", ERROR_NOT_ENOUGH_MEMORY);
  return made;
}

static void give_back(void *made) {
  if (made) HeapFree(GetProcessHeap(), 0, made);
}

// ----------------------------------------------------------------- the rights

// A name that no person, group or program of this PC has: only what runs in
// here gets it, so a right given to it is given to nobody else.
static PSID ours(void) {
  static PSID sid = NULL;
  if (!sid && !ConvertStringSidToSidW(L"S-1-9-1700907347-2821014359-1177382093-3390751828", &sid)) fail(FAULT_BOX, "a name of our own", GetLastError());
  return sid;
}

enum kind { WRITE, ONCE, READ, SHARE };

typedef struct {
  const wchar_t *path;
  enum kind kind;
} folder_t;

typedef struct {
  PSID sid;
  DWORD mask;
  BYTE flags;
} right_t;

// Everything but changing the rights themselves or whose file it is.
#define MAY_READ (FILE_GENERIC_READ | FILE_GENERIC_EXECUTE)
#define MAY_WRITE (MAY_READ | FILE_GENERIC_WRITE | FILE_DELETE_CHILD)
#define BELOW (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)
#define LONGEST 32768

static BOOL same_right(const ACCESS_ALLOWED_ACE *ace, const right_t *right) {
  return ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && EqualSid((PSID)&ace->SidStart, right->sid) &&
         ace->Header.AceFlags == right->flags && (ace->Mask & right->mask) == right->mask;
}

// Is this right one of these boxes'? With `every`, is it any box's at all: a
// program may make a file with a list of its own, open to every box or with a
// kind of right that nothing else here has. What can't be read as somebody
// else's then counts as a box's.
static BOOL of_a_box(ACE_HEADER *ace, PSID *boxes, int box_count, BOOL every) {
  static const SID_IDENTIFIER_AUTHORITY packages = SECURITY_APP_PACKAGE_AUTHORITY;
  const BYTE type = ace->AceType;
  // The kinds below all keep the name in the same place.
  PSID sid = (PSID)&((ACCESS_ALLOWED_ACE *)ace)->SidStart;
  if (every) {
    const BOOL known = type == ACCESS_ALLOWED_ACE_TYPE || type == ACCESS_DENIED_ACE_TYPE || type == ACCESS_ALLOWED_CALLBACK_ACE_TYPE || type == ACCESS_DENIED_CALLBACK_ACE_TYPE;
    return !known || EqualSid(sid, ours()) || !memcmp(GetSidIdentifierAuthority(sid), &packages, sizeof packages);
  }
  if (type != ACCESS_ALLOWED_ACE_TYPE) return FALSE;
  for (int box = 0; box < box_count; box += 1) if (EqualSid(sid, boxes[box])) return TRUE;
  return FALSE;
}

// What Windows didn't let `take` near: it does the rest first, then says so.
static DWORD kept_back = 0;

// Gives one file or folder exactly these rights for these boxes, and leaves
// everybody else's as they are; with `count` 0 it takes every box's away.
// Nothing below it is touched. `look` only asks whether they are there.
// Returns whether they were there already. A file that is gone meanwhile has
// nothing to give.
static BOOL set_rights(const wchar_t *path, const right_t *rights, int count, PSID *boxes, int box_count, BOOL look) {
  HANDLE file = CreateFileW(path, READ_CONTROL | (look ? 0 : WRITE_DAC), FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (file == INVALID_HANDLE_VALUE) {
    DWORD error = GetLastError();
    if (!look && (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND)) return TRUE;
    if (count == 0) {
      kept_back = error;
      return FALSE;
    }
    fail(FAULT_RIGHTS, "a folder's rights can't be opened", error);
  }
  PACL old = NULL;
  PSECURITY_DESCRIPTOR held = NULL;
  DWORD error = GetSecurityInfo(file, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &old, NULL, &held);
  if (error != ERROR_SUCCESS) fail(FAULT_RIGHTS, "a folder's rights can't be read", error);
  // No list at all means open to everybody. Nothing of ours looks like that,
  // but a program can make such a file, and must not stop the rest with it: it
  // gets a list, its owner's, who is the person, and Windows' own.
  PSECURITY_DESCRIPTOR plain = NULL;
  BOOL there_is, by_default;
  if (!old && (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)", SDDL_REVISION_1, &plain, NULL) ||
               !GetSecurityDescriptorDacl(plain, &there_is, &old, &by_default) || !old)) {
    fail(FAULT_RIGHTS, "a file without rights", GetLastError());
  }

  int there = 0;
  int ours = 0;
  DWORD size = old->AclSize;
  for (int at = 0; at < count; at += 1) size += (DWORD)(sizeof(ACCESS_ALLOWED_ACE) + GetLengthSid(rights[at].sid));
  for (WORD at = 0; at < old->AceCount; at += 1) {
    ACE_HEADER *ace;
    if (!GetAce(old, at, (void **)&ace)) fail(FAULT_RIGHTS, "a right can't be read", GetLastError());
    if (of_a_box(ace, boxes, box_count, count == 0)) ours += 1;
    for (int right = 0; right < count; right += 1) if (same_right((ACCESS_ALLOWED_ACE *)ace, &rights[right])) there += 1;
  }
  BOOL ready = !plain && there == count && ours == count;
  if (ready || look) {
    LocalFree(plain);
    LocalFree(held);
    CloseHandle(file);
    return ready;
  }

  // The order Windows keeps: refusals first, then what was given here, then
  // what came from above. Ours go in front of the first one they may precede.
  PACL list = room(size);
  if (!InitializeAcl(list, size, old->AclRevision < ACL_REVISION ? ACL_REVISION : old->AclRevision)) fail(FAULT_RIGHTS, "a new list of rights", GetLastError());
  int given = 0;
  for (WORD at = 0; at <= old->AceCount; at += 1) {
    ACE_HEADER *ace = NULL;
    if (at < old->AceCount && !GetAce(old, at, (void **)&ace)) fail(FAULT_RIGHTS, "a right can't be read", GetLastError());
    BOOL inherited = ace && (ace->AceFlags & INHERITED_ACE);
    BOOL refusal = ace && ace->AceType != ACCESS_ALLOWED_ACE_TYPE;
    for (; given < count; given += 1) {
      BOOL from_above = (rights[given].flags & INHERITED_ACE) != 0;
      if (ace && (from_above || (refusal && !inherited))) break;
      if (!AddAccessAllowedAceEx(list, ACL_REVISION, rights[given].flags, rights[given].mask, rights[given].sid)) fail(FAULT_RIGHTS, "a right can't be added", GetLastError());
    }
    if (!ace) break;
    if (!of_a_box(ace, boxes, box_count, count == 0) && !AddAce(list, old->AclRevision, MAXDWORD, ace, ace->AceSize)) fail(FAULT_RIGHTS, "a right can't be kept", GetLastError());
  }

  SECURITY_DESCRIPTOR fresh;
  SECURITY_DESCRIPTOR_CONTROL control = 0;
  DWORD revision;
  const SECURITY_DESCRIPTOR_CONTROL kept = SE_DACL_AUTO_INHERITED | SE_DACL_PROTECTED;
  if (!GetSecurityDescriptorControl(held, &control, &revision) || !InitializeSecurityDescriptor(&fresh, SECURITY_DESCRIPTOR_REVISION) ||
      !SetSecurityDescriptorDacl(&fresh, TRUE, list, FALSE) ||
      !SetSecurityDescriptorControl(&fresh, kept | SE_DACL_AUTO_INHERIT_REQ,
                                    (SECURITY_DESCRIPTOR_CONTROL)((control & kept) | (control & SE_DACL_AUTO_INHERITED ? SE_DACL_AUTO_INHERIT_REQ : 0))) ||
      // The kernel's own call, for this one object: SetSecurityInfo would walk
      // everything below, and could follow a link out of the folder.
      !SetKernelObjectSecurity(file, DACL_SECURITY_INFORMATION, &fresh)) {
    fail(FAULT_RIGHTS, "a folder's rights can't be set", GetLastError());
  }
  give_back(list);
  LocalFree(plain);
  LocalFree(held);
  CloseHandle(file);
  return FALSE;
}

typedef struct {
  PSID boxes[2];
  int box_count;
  DWORD mask;
  BOOL take;
} grant_t;

// Everything below a folder, whose path is in `path`. A link is a thing of its
// own here: what it leads to is never touched.
static void walk(wchar_t *path, size_t length, const grant_t *grant) {
  WIN32_FIND_DATAW found;
  if (length + 2 >= LONGEST) fail(FAULT_RIGHTS, "a path is too long", 0);
  wcscpy(path + length, L"\\*");
  HANDLE search = FindFirstFileExW(path, FindExInfoBasic, &found, FindExSearchNameMatch, NULL, FIND_FIRST_EX_LARGE_FETCH);
  path[length] = 0;
  if (search == INVALID_HANDLE_VALUE) {
    DWORD error = GetLastError();
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return;
    if (grant->take) {
      kept_back = error;
      return;
    }
    fail(FAULT_RIGHTS, "a folder can't be listed", error);
  }
  do {
    if (!wcscmp(found.cFileName, L".") || !wcscmp(found.cFileName, L"..")) continue;
    size_t name = wcslen(found.cFileName);
    if (length + name + 2 >= LONGEST) fail(FAULT_RIGHTS, "a path is too long", 0);
    path[length] = L'\\';
    wcscpy(path + length + 1, found.cFileName);
    BOOL folder = (found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    BOOL link = (found.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    right_t rights[2];
    for (int box = 0; box < grant->box_count; box += 1) {
      rights[box].sid = grant->boxes[box];
      rights[box].mask = grant->mask;
      rights[box].flags = (BYTE)(INHERITED_ACE | (folder ? BELOW : 0));
    }
    set_rights(path, rights, grant->take ? 0 : grant->box_count, (PSID *)grant->boxes, grant->box_count, FALSE);
    if (folder && !link) walk(path, length + 1 + name, grant);
    path[length] = 0;
  } while (FindNextFileW(search, &found));
  DWORD error = GetLastError();
  FindClose(search);
  if (error != ERROR_NO_MORE_FILES) fail(FAULT_RIGHTS, "a folder can't be listed to its end", error);
}

// Two starts at once, of one window or of two: one does it, one waits.
static HANDLE my_turn(unsigned long long mark, enum fault fault, const char *what) {
  wchar_t name[64];
  swprintf(name, 64, L"Local\\runnable-lock-%016llx", mark);
  HANDLE turn = CreateMutexW(NULL, FALSE, name);
  DWORD waited = turn ? WaitForSingleObject(turn, 120000) : WAIT_FAILED;
  if (waited != WAIT_OBJECT_0 && waited != WAIT_ABANDONED) fail(fault, what, GetLastError());
  return turn;
}

static void next_turn(HANDLE turn) {
  ReleaseMutex(turn);
  CloseHandle(turn);
}

// Whether a folder's rights are there. Its own list says so for everything
// below it, but for the program that is about to start: a newer Node is put
// into the folder of the old one as a second name of a file from elsewhere,
// and a file keeps its own list under every name.
static BOOL ready(const wchar_t *path, size_t length, const right_t *rights, int count, const grant_t *grant, const wchar_t *program) {
  if (!set_rights(path, rights, count, (PSID *)grant->boxes, grant->box_count, TRUE)) return FALSE;
  // After the four signs for a long path, which the program's has not.
  if (!program || wcslen(program) <= length - 4 || _wcsnicmp(program, path + 4, length - 4) || program[length - 4] != L'\\') return TRUE;
  // Not there at all is Windows' to say, at the start.
  if (GetFileAttributesW(program) == INVALID_FILE_ATTRIBUTES) return TRUE;
  right_t own[2];
  for (int box = 0; box < grant->box_count; box += 1) own[box] = (right_t){ grant->boxes[box], grant->mask, INHERITED_ACE };
  return set_rights(program, own, grant->box_count, (PSID *)grant->boxes, grant->box_count, TRUE);
}

// A folder's own rights are set last, after everything below it, so they also
// say that the rest is done: one cut off halfway is simply done again, and one
// that was replaced (an update of the libraries) starts over by itself.
// `program` is what is about to start, or NULL.
static void grant_folder(const folder_t *folder, PSID box, const wchar_t *program, BOOL again, BOOL take) {
  static wchar_t path[LONGEST];
  const wchar_t *plain = folder->path;
  size_t length = wcslen(plain);
  wchar_t letter = (wchar_t)(plain[0] | 0x20);
  // A folder on a disk of this PC, written whole, never a disk itself.
  if (length < 4 || length > LONGEST - 16 || letter < L'a' || letter > L'z' || plain[1] != L':' || plain[2] != L'\\' || plain[length - 1] == L'\\' ||
      wcspbrk(plain, L"/\"<>|?*") || wcsstr(plain, L"\\.\\") || wcsstr(plain, L"\\..\\") || wcsstr(plain, L"\\\\")) {
    fail(FAULT_WORDS, "a folder isn't written whole and plain", 0);
  }
  wcscpy(path, L"\\\\?\\");
  wcscpy(path + 4, plain);
  length += 4;
  DWORD attributes = GetFileAttributesW(path);
  if (attributes == INVALID_FILE_ATTRIBUTES) fail(FAULT_RIGHTS, "a folder isn't there", GetLastError());
  if (!(attributes & FILE_ATTRIBUTE_DIRECTORY) || (attributes & FILE_ATTRIBUTE_REPARSE_POINT)) fail(FAULT_RIGHTS, "a folder is a file or a link", 0);

  HANDLE here = CreateFileW(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
  DWORD keeps = 0;
  if (here == INVALID_HANDLE_VALUE || !GetVolumeInformationByHandleW(here, NULL, 0, NULL, NULL, &keeps, NULL, 0)) fail(FAULT_RIGHTS, "a folder's disk can't be asked", GetLastError());
  CloseHandle(here);
  if (!(keeps & FILE_PERSISTENT_ACLS)) fail(FAULT_RIGHTS, "a folder's disk keeps no rights", 0);

  // Each right is given twice: to the box, and to OURS, which is the only name
  // of the two that Windows' second look at a program's rights knows.
  grant_t grant = { { box, ours() }, 2, MAY_READ, take };
  static DWORD every_small[SECURITY_MAX_SID_SIZE / sizeof(DWORD)];
  if (folder->kind == SHARE) {
    // Any box of ours may read these: they hold nothing of the person's, and
    // are given once instead of once per runnable.
    PSID sid = NULL;
    if (!ConvertStringSidToSidW(L"S-1-15-2-2", &sid) || !CopySid(sizeof every_small, every_small, sid)) fail(FAULT_RIGHTS, "the name of every small box", GetLastError());
    LocalFree(sid);
    grant.boxes[0] = every_small;
  }
  right_t rights[4];
  int count = 0;
  if (folder->kind == WRITE || folder->kind == ONCE) {
    grant.mask = MAY_WRITE | DELETE;
    // The folder itself can't be deleted or renamed from inside.
    for (int at = 0; at < grant.box_count; at += 1) {
      rights[count++] = (right_t){ grant.boxes[at], MAY_WRITE, 0 };
      rights[count++] = (right_t){ grant.boxes[at], MAY_WRITE | DELETE, BELOW | INHERIT_ONLY_ACE };
    }
  } else {
    for (int at = 0; at < grant.box_count; at += 1) rights[count++] = (right_t){ grant.boxes[at], MAY_READ, BELOW };
  }
  if (take) count = 0;

  if (!again && !take && ready(path, length, rights, count, &grant, program)) return;

  unsigned long long mark = 14695981039346656037ull;
  for (size_t at = 4; at < length; at += 1) mark = (mark ^ (unsigned long long)towlower(path[at])) * 1099511628211ull;
  HANDLE turn = my_turn(mark, FAULT_RIGHTS, "another start holds a folder's rights");
  if (again || take || !ready(path, length, rights, count, &grant, program)) {
    walk(path, length, &grant);
    set_rights(path, rights, count, grant.boxes, grant.box_count, FALSE);
  }
  next_turn(turn);
}

static void all_taken(void) {
  if (kept_back) fail(FAULT_RIGHTS, "a right can't be taken back", kept_back);
}

// -------------------------------------------------------------- the lock's parts

static unsigned skipped = 0;
enum { SKIP_DISKS = 1, SKIP_DESKTOP = 2, SKIP_LIMITS = 4, SKIP_PROFILE = 8, SKIP_SCREEN = 32 };

// SMALL: the box Windows calls "less privileged". What Windows opens to every
// box stays shut to it, but for the few services in MAY.
// NAMES: its rights are asked a second time, for the names in a list of ours,
// and the person's sign-in isn't in it (`smaller_token`).
// FEW: nor is any other name of the person's: Windows' settings of theirs are
// shut too. PEOPLE: "signed in" is in the list as well.
enum { SMALL = 1, NAMES = 2, FEW = 4, PEOPLE = 8, DOORS = 16, FIRST_MAY = 32 };
static unsigned kind_of_box = SMALL | NAMES | FEW | (FIRST_MAY << 1);

// Windows makes these numbers from a service's name: S-1-15-3-1024 and the
// SHA-256 of the name in capitals.
static const struct { const wchar_t *name, *sid; } MAY[] = {
  { L"crypto", L"S-1-15-3-1024-3203351429-2120443784-2872670797-1918958302-2829055647-4275794519-765664414-2751773334" },
  { L"registry", L"S-1-15-3-1024-1065365936-1281604716-3511738428-1654721687-432734479-3232135806-4053264122-3456934681" },
  { L"com", L"S-1-15-3-1024-2405443489-874036122-4286035555-1823921565-1746547431-2453885448-3625952902-991631256" },
  { L"instrumentation", L"S-1-15-3-1024-3153509613-960666767-3724611135-2725662640-12138253-543910227-1950414635-4190290187" },
  { L"experience", L"S-1-15-3-1024-1502825166-1963708345-2616377461-2562897074-4192028372-3968301570-1997628692-1435953622" },
};
enum { MAY_COUNT = sizeof MAY / sizeof *MAY };

// The box: the same name gives the same one, on this PC and for this person.
static PSID box_of(const wchar_t *name) {
  PSID sid = NULL;
  HRESULT made = skipped & SKIP_PROFILE ? HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS) : CreateAppContainerProfile(name, name, name, NULL, 0, &sid);
  if (made == HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)) made = DeriveAppContainerSidFromAppContainerName(name, &sid);
  if (FAILED(made) || !sid) fail(FAULT_BOX, "no box", (DWORD)made);
  return sid;
}

// Who started this. Its number alone could be another program's by now, so the
// one behind it has to be older than this one.
static HANDLE the_app(void) {
  HANDLE list = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  PROCESSENTRY32W entry;
  DWORD parent = 0;
  entry.dwSize = sizeof entry;
  if (list == INVALID_HANDLE_VALUE) fail(FAULT_APP, "the list of programs", GetLastError());
  for (BOOL more = Process32FirstW(list, &entry); more; more = Process32NextW(list, &entry)) {
    if (entry.th32ProcessID == GetCurrentProcessId()) parent = entry.th32ParentProcessID;
  }
  CloseHandle(list);
  HANDLE app = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, parent);
  if (!app) fail(FAULT_APP, "the app is gone or can't be watched", GetLastError());
  FILETIME theirs, mine, other;
  if (!GetProcessTimes(app, &theirs, &other, &other, &other) || !GetProcessTimes(GetCurrentProcess(), &mine, &other, &other, &other)) fail(FAULT_APP, "the app's age", GetLastError());
  if (CompareFileTime(&theirs, &mine) > 0) fail(FAULT_APP, "the app is gone", 0);
  return app;
}

// Ends all its programs when its last handle closes, which is this program's
// end, whatever that was. No program can leave it: it allows no breaking away.
static HANDLE new_job(void) {
  HANDLE job = CreateJobObjectW(NULL, NULL);
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
  JOBOBJECT_BASIC_UI_RESTRICTIONS screen;
  ZeroMemory(&limits, sizeof limits);
  limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
  limits.BasicLimitInformation.ActiveProcessLimit = 256;
  // The clipboard both ways, windows of other programs, the screen's and the
  // system's settings, shared names, other desktops, signing out.
  screen.UIRestrictionsClass = JOB_OBJECT_UILIMIT_READCLIPBOARD | JOB_OBJECT_UILIMIT_WRITECLIPBOARD | JOB_OBJECT_UILIMIT_HANDLES |
                               JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS | JOB_OBJECT_UILIMIT_GLOBALATOMS |
                               JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_EXITWINDOWS;
  if (!job || !SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof limits)) fail(FAULT_JOB, "no job", GetLastError());
  if (!(skipped & SKIP_LIMITS) && !SetInformationJobObject(job, JobObjectBasicUIRestrictions, &screen, sizeof screen)) fail(FAULT_JOB, "the job's limits", GetLastError());
  return job;
}

// A desktop nobody looks at. The clipboard belongs to all desktops, which is
// what the job's limits are for. Returns its whole name.
static wchar_t *new_desktop(PSID box) {
  static wchar_t name[400];
  wchar_t station[200], *box_text = NULL, rights[600];
  DWORD size = 0;
  SECURITY_ATTRIBUTES attributes = { sizeof attributes, NULL, FALSE };
  if (!GetUserObjectInformationW(GetProcessWindowStation(), UOI_NAME, station, sizeof station, &size)) fail(FAULT_DESKTOP, "the station's name", GetLastError());
  if (!ConvertSidToStringSidW(box, &box_text)) fail(FAULT_DESKTOP, "the box's name", GetLastError());
  // The programs of this sign-in, as on the usual desktop, and of all boxes
  // this one only, at a box's own level.
  swprintf(rights, 600, L"D:P(A;;GA;;;WD)(A;;GRGWGX;;;%ls)S:(ML;;NW;;;LW)", box_text);
  LocalFree(box_text);
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(rights, SDDL_REVISION_1, &attributes.lpSecurityDescriptor, NULL)) fail(FAULT_DESKTOP, "a desktop's rights", GetLastError());
  swprintf(name, 400, L"%ls\\runnable-%lu", station, (unsigned long)GetCurrentProcessId());
  // Kept open to the end: a desktop is gone with its last handle.
  if (!CreateDesktopW(wcsrchr(name, L'\\') + 1, NULL, NULL, 0, GENERIC_ALL, &attributes)) fail(FAULT_DESKTOP, "no desktop", GetLastError());
  LocalFree(attributes.lpSecurityDescriptor);
  return name;
}

// The desktops the person looks at: the one the app is on, and the usual one.
enum { PERSONS_DESKTOPS = 2 };
static const wchar_t *persons_desktop(int which) {
  static wchar_t name[200];
  DWORD size = 0;
  if (which == 1) return L"Default";
  if (!GetUserObjectInformationW(GetThreadDesktop(GetCurrentThreadId()), UOI_NAME, name, sizeof name, &size)) fail(FAULT_DESKTOP, "the desktop's name", GetLastError());
  return name;
}

// Adds one right, or one refusal, to a desktop or a station, if it isn't there.
// It is gone when the person signs out, and put there again by the next start.
static void add_right(HANDLE object, BYTE type, DWORD mask, PSID who) {
  HANDLE turn = my_turn(1, FAULT_DESKTOP, "another start holds the desktop's rights");
  PACL old = NULL;
  PSECURITY_DESCRIPTOR held = NULL;
  BOOL there = FALSE;
  if (GetSecurityInfo(object, SE_WINDOW_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &old, NULL, &held) != ERROR_SUCCESS || !old) fail(FAULT_DESKTOP, "the desktop's rights can't be read", GetLastError());
  for (WORD at = 0; at < old->AceCount; at += 1) {
    ACCESS_ALLOWED_ACE *ace;
    if (GetAce(old, at, (void **)&ace) && ace->Header.AceType == type && EqualSid((PSID)&ace->SidStart, who) && (ace->Mask & mask) == mask) there = TRUE;
  }
  if (!there) {
    SECURITY_INFORMATION what = DACL_SECURITY_INFORMATION;
    SECURITY_DESCRIPTOR fresh;
    DWORD size = old->AclSize + (DWORD)sizeof(ACCESS_ALLOWED_ACE) + GetLengthSid(who);
    PACL list = room(size);
    // Refusals go first, as Windows wants it.
    BOOL made = InitializeAcl(list, size, old->AclRevision) && (type != ACCESS_DENIED_ACE_TYPE || AddAccessDeniedAce(list, old->AclRevision, mask, who));
    for (WORD at = 0; made && at < old->AceCount; at += 1) {
      ACE_HEADER *ace;
      made = GetAce(old, at, (void **)&ace) && AddAce(list, old->AclRevision, MAXDWORD, ace, ace->AceSize);
    }
    made = made && (type != ACCESS_ALLOWED_ACE_TYPE || AddAccessAllowedAce(list, old->AclRevision, mask, who));
    if (!made || !InitializeSecurityDescriptor(&fresh, SECURITY_DESCRIPTOR_REVISION) || !SetSecurityDescriptorDacl(&fresh, TRUE, list, FALSE) ||
        !SetUserObjectSecurity(object, &what, &fresh)) {
      fail(FAULT_DESKTOP, "the desktop's rights can't be set", GetLastError());
    }
    give_back(list);
  }
  LocalFree(held);
  next_turn(turn);
}

// A desktop of its own doesn't keep a program there: Windows lets every box
// open the person's, and any program may go to a desktop it can open. The
// person's are opened to their sign-in, whose name our programs don't have
// (`smaller_token`). The station both are on has to let them in by OURS then:
// to find their own desktop, and nothing more. No clipboard, no screen.
static void open_station(void) {
  wchar_t name[200];
  DWORD size = 0;
  if (!GetUserObjectInformationW(GetProcessWindowStation(), UOI_NAME, name, sizeof name, &size)) fail(FAULT_DESKTOP, "the station's name", GetLastError());
  HWINSTA station = OpenWindowStationW(name, FALSE, READ_CONTROL | WRITE_DAC);
  if (!station) fail(FAULT_DESKTOP, "the station can't be opened", GetLastError());
  add_right(station, ACCESS_ALLOWED_ACE_TYPE, READ_CONTROL | WINSTA_READATTRIBUTES | WINSTA_ACCESSGLOBALATOMS, ours());
  CloseWindowStation(station);
}

// What this program holds, less. Windows asks a token with a list of names in
// it twice: once as ever, and once as if it had the names in the list only.
// The list has every name this program has but the sign-in's, which is what
// opens the person's desktops, and OURS. No privilege is left either.
#ifdef LOCK_BENCH
static const wchar_t *also[16];
static int also_count = 0;
static BOOL tell = FALSE;

static void told(const char *what, DWORD number) {
  char line[120];
  int length = snprintf(line, sizeof line, "%s %lu\n", what, (unsigned long)number);
  if (tell && length > 0) say(line, (size_t)length, STD_ERROR_HANDLE);
}

// Can the box's own place for names be opened to OURS?
static void open_doors(PSID box) {
  wchar_t path[600], *text = NULL;
  DWORD session = 0;
  ProcessIdToSessionId(GetCurrentProcessId(), &session);
  ConvertSidToStringSidW(box, &text);
  swprintf(path, 600, L"\\\\.\\pipe\\Sessions\\%lu\\AppContainerNamedObjects\\%ls\\", (unsigned long)session, text);
  for (int slash = 1; slash >= 0; slash -= 1) {
    if (!slash) path[wcslen(path) - 1] = 0;
    HANDLE place = CreateFileW(path, READ_CONTROL | WRITE_DAC, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    told(slash ? "pipes/slash" : "pipes/plain", place == INVALID_HANDLE_VALUE ? GetLastError() : 0);
    if (place == INVALID_HANDLE_VALUE) {
      place = CreateFileW(path, READ_CONTROL, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
      told("pipes/read-only", place == INVALID_HANDLE_VALUE ? GetLastError() : 0);
    }
    if (place == INVALID_HANDLE_VALUE) continue;
    PSECURITY_DESCRIPTOR held = NULL, fresh = NULL;
    PACL list = NULL;
    DWORD error = GetSecurityInfo(place, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &list, NULL, &held);
    told("pipes/rights", error);
    wchar_t *words = NULL;
    if (!error && ConvertSecurityDescriptorToStringSecurityDescriptorW(held, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &words, NULL)) {
      wchar_t more[2000], *ours_text = NULL;
      char line[80];
      for (WORD at = 0; list && at < list->AceCount; at += 1) {
        ACCESS_ALLOWED_ACE *ace;
        wchar_t *who = NULL;
        GetAce(list, at, (void **)&ace);
        ConvertSidToStringSidW((PSID)&ace->SidStart, &who);
        snprintf(line, sizeof line, "pipes/%s/%x/%.12ls", ace->Header.AceType ? "no" : "yes", ace->Header.AceFlags, who ? who : L"?");
        told(line, ace->Mask);
      }
      ConvertSidToStringSidW(ours(), &ours_text);
      swprintf(more, 2000, L"%ls(A;OICI;GA;;;%ls)", words, ours_text);
      if (ConvertStringSecurityDescriptorToSecurityDescriptorW(more, SDDL_REVISION_1, &fresh, NULL)) told("pipes/opened", SetKernelObjectSecurity(place, DACL_SECURITY_INFORMATION, fresh) ? 0 : GetLastError());
    }
    CloseHandle(place);
    break;
  }
}
#endif

static HANDLE smaller_token(PSID box) {
  HANDLE own = NULL, made = NULL;
  DWORD size = 0;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT, &own)) fail(FAULT_BOX, "this program's rights", GetLastError());
  GetTokenInformation(own, TokenGroups, NULL, 0, &size);
  TOKEN_GROUPS *groups = room(size);
  if (!GetTokenInformation(own, TokenGroups, groups, size, &size)) fail(FAULT_BOX, "this program's groups", GetLastError());
  GetTokenInformation(own, TokenUser, NULL, 0, &size);
  TOKEN_USER *person = room(size);
  if (!GetTokenInformation(own, TokenUser, person, size, &size)) fail(FAULT_BOX, "whose program this is", GetLastError());
  SID_AND_ATTRIBUTES *names = room((groups->GroupCount + 24) * sizeof *names);
  static const wchar_t *const few[] = { L"S-1-1-0", L"S-1-5-32-545", L"S-1-5-11" };
  DWORD count = 0;
  names[count++].Sid = ours();
  if (!(kind_of_box & FEW)) names[count++].Sid = person->User.Sid;
  for (int at = 0; (kind_of_box & FEW) && at < (kind_of_box & PEOPLE ? 3 : 2); at += 1) if (!ConvertStringSidToSidW(few[at], &names[count++].Sid)) fail(FAULT_BOX, "names", GetLastError());
  for (DWORD at = 0; !(kind_of_box & FEW) && at < groups->GroupCount; at += 1) {
    const DWORD is = groups->Groups[at].Attributes;
    if ((is & (SE_GROUP_INTEGRITY | SE_GROUP_USE_FOR_DENY_ONLY)) || !(is & SE_GROUP_ENABLED)) continue;
    if ((is & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID) continue;
    names[count++].Sid = groups->Groups[at].Sid;
  }
#ifdef LOCK_BENCH
  for (DWORD at = 0; at < groups->GroupCount; at += 1) {
    wchar_t *who = NULL;
    char line[80];
    ConvertSidToStringSidW(groups->Groups[at].Sid, &who);
    snprintf(line, sizeof line, "group/%.12ls", who);
    told(line, groups->Groups[at].Attributes);
  }
  for (int at = 0; at < also_count; at += 1) {
    if (!wcscmp(also[at], L"person")) names[count++].Sid = person->User.Sid;
    else if (!ConvertStringSidToSidW(also[at], &names[count++].Sid)) fail(FAULT_BOX, "names", GetLastError());
  }
#endif
  if (!CreateRestrictedToken(own, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, count, names, &made)) fail(FAULT_BOX, "no smaller rights", GetLastError());
  // What its programs make without a word about rights: theirs, by every name
  // they are asked for, and the person's.
  wchar_t rights[900], *person_text = NULL, *box_text = NULL, *our_text = NULL;
  PSECURITY_DESCRIPTOR plain = NULL;
  TOKEN_DEFAULT_DACL list = { NULL };
  BOOL there, by_default;
  if (!ConvertSidToStringSidW(person->User.Sid, &person_text) || !ConvertSidToStringSidW(box, &box_text) || !ConvertSidToStringSidW(ours(), &our_text)) fail(FAULT_BOX, "names", GetLastError());
  swprintf(rights, 900, L"D:(A;;GA;;;%ls)(A;;GA;;;SY)(A;;GA;;;%ls)(A;;GA;;;%ls)", person_text, our_text, box_text);
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(rights, SDDL_REVISION_1, &plain, NULL) || !GetSecurityDescriptorDacl(plain, &there, &list.DefaultDacl, &by_default) ||
      !SetTokenInformation(made, TokenDefaultDacl, &list, sizeof list)) {
    fail(FAULT_BOX, "what its programs make can't be theirs", GetLastError());
  }
  LocalFree(plain);
  LocalFree(person_text);
  LocalFree(box_text);
  LocalFree(our_text);
  give_back(names);
  give_back(groups);
  give_back(person);
  CloseHandle(own);
  return made;
}

// Can the program, as it will run, list this folder? Asked of Windows with the
// program's own token.
static BOOL opens(const wchar_t *folder, DWORD access) {
  HANDLE file = CreateFileW(folder, access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
  if (file != INVALID_HANDLE_VALUE) {
    CloseHandle(file);
    return TRUE;
  }
  // Not an answer about the folder: the question itself didn't work.
  DWORD error = GetLastError();
  if (error == ERROR_BAD_IMPERSONATION_LEVEL) fail(FAULT_SHUT, "the program's rights can't be tried", error);
  return FALSE;
}

// Does what Windows opens to every box open to this one? Asked about a thing
// that is open to everybody and to every box, and is nowhere.
static BOOL counts_as_any_box(HANDLE token) {
  PSECURITY_DESCRIPTOR thing = NULL;
  GENERIC_MAPPING none = { 1, 1, 1, 1 };
  PRIVILEGE_SET used;
  DWORD size = sizeof used, given = 0;
  BOOL open = FALSE;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:SYG:SYD:(A;;0x1;;;WD)(A;;0x1;;;S-1-15-2-1)", SDDL_REVISION_1, &thing, NULL) ||
      !AccessCheck(thing, token, 1, &none, &used, &size, &given, &open)) {
    fail(FAULT_SHUT, "the program's box can't be tried", GetLastError());
  }
  LocalFree(thing);
  return open;
}

// Any right at all on a desktop counts.
static BOOL opens_desktop(const wchar_t *name) {
  HDESK desktop = OpenDesktopW(name, 0, FALSE, MAXIMUM_ALLOWED);
  if (desktop) CloseDesktop(desktop);
  return desktop != NULL;
}

// A disk without rights of its own, as most USB sticks are, may be open to
// every box. The list of rights can't say so, so each one is tried. A network
// drive is behind the network, which is shut, and could keep this waiting.
static void prove_disks(DWORD letters, HANDLE token) {
  if (skipped & SKIP_DISKS) return;
  for (int at = 0; at < 26; at += 1) {
    wchar_t root[] = { (wchar_t)(L'A' + at), L':', L'\\', 0 };
    if (!(letters & (1u << at)) || GetDriveTypeW(root) == DRIVE_REMOTE) continue;
    if (!SetThreadToken(NULL, token)) fail(FAULT_SHUT, "the program's rights can't be used", GetLastError());
    BOOL open = opens(root, FILE_LIST_DIRECTORY);
    RevertToSelf();
    // Bro's tools read the letter in it (fullAppFolder.ts).
    char which[] = "disk ?: is open to every program";
    which[5] = (char)('A' + at);
    if (open) fail(FAULT_DISK, which, 0);
  }
}

// The lock, tried on the program that is about to run.
static HANDLE prove(HANDLE program, HANDLE job, PSID box, const SID_AND_ATTRIBUTES *services, DWORD service_count, const folder_t *folders, int folder_count) {
  HANDLE own = NULL, token = NULL;
  BOOL in_job = FALSE;
  DWORD boxed = 0, size = 0;
  // Windows wants these to start at a round address.
  ULONG_PTR held[(sizeof(TOKEN_APPCONTAINER_INFORMATION) + SECURITY_MAX_SID_SIZE) / sizeof(ULONG_PTR) + 1];
  ULONG_PTR capabilities[128];
  if (!IsProcessInJob(program, job, &in_job) || !in_job) fail(FAULT_SHUT, "the program isn't in the job", GetLastError());
  if (!OpenProcessToken(program, TOKEN_QUERY | TOKEN_DUPLICATE, &own)) fail(FAULT_SHUT, "the program's rights can't be read", GetLastError());
  if (!GetTokenInformation(own, TokenIsAppContainer, &boxed, sizeof boxed, &size) || !boxed ||
      !GetTokenInformation(own, TokenAppContainerSid, held, sizeof held, &size) || !EqualSid(((TOKEN_APPCONTAINER_INFORMATION *)held)->TokenAppContainer, box) ||
      !GetTokenInformation(own, TokenCapabilities, capabilities, sizeof capabilities, &size) || ((TOKEN_GROUPS *)capabilities)->GroupCount != service_count) {
    fail(FAULT_SHUT, "the program isn't in its box", GetLastError());
  }
  for (DWORD at = 0; at < service_count; at += 1) {
    BOOL meant = FALSE;
    for (DWORD service = 0; service < service_count; service += 1) meant = meant || EqualSid(((TOKEN_GROUPS *)capabilities)->Groups[at].Sid, services[service].Sid);
    if (!meant) fail(FAULT_SHUT, "the program may use more than it should", 0);
  }
  if ((kind_of_box & NAMES) && !IsTokenRestricted(own)) fail(FAULT_SHUT, "the program holds the person's rights", 0);
  if (!DuplicateTokenEx(own, TOKEN_QUERY | TOKEN_IMPERSONATE, NULL, SecurityImpersonation, TokenImpersonation, &token)) fail(FAULT_SHUT, "the program's rights can't be copied", GetLastError());
  CloseHandle(own);

  wchar_t person[MAX_PATH + 1];
  HANDLE mine = NULL;
  size = MAX_PATH;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mine) || !GetUserProfileDirectoryW(mine, person, &size)) fail(FAULT_SHUT, "the person's folder has no name", GetLastError());
  CloseHandle(mine);
  // Asked while this thread still has its own rights.
  const wchar_t *desktops[PERSONS_DESKTOPS];
  for (int at = 0; at < PERSONS_DESKTOPS; at += 1) desktops[at] = persons_desktop(at);
  if (!SetThreadToken(NULL, token)) fail(FAULT_SHUT, "the program's rights can't be used", GetLastError());
  // One that has to work, so that the ones that must not prove something.
  for (int at = 0; at < folder_count; at += 1) {
    if (folders[at].kind != WRITE && folders[at].kind != ONCE) continue;
    if (!opens(folders[at].path, FILE_LIST_DIRECTORY | FILE_ADD_FILE)) fail(FAULT_SHUT, "the program can't use its own folder", GetLastError());
  }
  if (opens(person, FILE_LIST_DIRECTORY)) fail(FAULT_SHUT, "the person's folder is open to the program", 0);
  if ((kind_of_box & SMALL) && counts_as_any_box(token)) fail(FAULT_SHUT, "the program has every box's rights", 0);
  for (int at = 0; !(skipped & (SKIP_DESKTOP | SKIP_SCREEN)) && at < PERSONS_DESKTOPS; at += 1) {
    if (opens_desktop(desktops[at])) fail(FAULT_DESKTOP, "the person's desktop is open to the program", 0);
  }
  RevertToSelf();
  prove_disks(GetLogicalDrives(), token);
  return token;
}

// ------------------------------------------------------------------------ run

// What this program was handed for `which`, or nowhere, for the program.
static HANDLE passed_on(DWORD which) {
  HANDLE own = GetStdHandle(which);
  HANDLE copy = NULL;
  if (own && own != INVALID_HANDLE_VALUE && DuplicateHandle(GetCurrentProcess(), own, GetCurrentProcess(), &copy, 0, TRUE, DUPLICATE_SAME_ACCESS)) return copy;
  // A box can't open this one itself.
  SECURITY_ATTRIBUTES handed = { sizeof handed, NULL, TRUE };
  copy = CreateFileW(L"NUL", which == STD_INPUT_HANDLE ? GENERIC_READ : GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &handed, OPEN_EXISTING, 0, NULL);
  if (copy == INVALID_HANDLE_VALUE) fail(FAULT_START, "nowhere to write", GetLastError());
  return copy;
}

static void set_attribute(LPPROC_THREAD_ATTRIBUTE_LIST list, DWORD_PTR which, void *value, size_t size) {
  if (!UpdateProcThreadAttribute(list, 0, which, value, size, NULL, NULL)) fail(FAULT_START, "a part of the start", GetLastError());
}

static int run(PSID box, const folder_t *folders, int folder_count, wchar_t **words, int word_count) {
  const wchar_t *program = words[0];
  size_t length = wcslen(program);
  // Never a script: Windows would hand it to a shell, which reads words its own way.
  if (length < 8 || program[1] != L':' || _wcsicmp(program + length - 4, L".exe")) fail(FAULT_WORDS, "the program isn't a whole path to an .exe", 0);
  size_t size = 1;
  for (int at = 0; at < word_count; at += 1) size += quote(words[at], NULL) + 3;
  if (size > 32767) fail(FAULT_WORDS, "the words are too long", 0);
  wchar_t *line = room(size * sizeof *line);
  size = 0;
  // The first word is read by other rules: in quotes, as it is.
  line[size++] = L'"';
  wcscpy(line + size, program);
  size += length;
  line[size++] = L'"';
  for (int at = 1; at < word_count; at += 1) {
    line[size++] = L' ';
    size += quote(words[at], line + size);
  }

  HANDLE app = the_app();
  for (int at = 0; at < folder_count; at += 1) grant_folder(&folders[at], box, program, folders[at].kind == READ, FALSE);
  HANDLE job = new_job();

  STARTUPINFOEXW start;
  PROCESS_INFORMATION made;
  ZeroMemory(&start, sizeof start);
  start.StartupInfo.cb = sizeof start;
  start.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
  start.StartupInfo.hStdInput = passed_on(STD_INPUT_HANDLE);
  start.StartupInfo.hStdOutput = passed_on(STD_OUTPUT_HANDLE);
  start.StartupInfo.hStdError = passed_on(STD_ERROR_HANDLE);
  if (!(skipped & SKIP_DESKTOP)) start.StartupInfo.lpDesktop = new_desktop(box);
  if (!(skipped & SKIP_DESKTOP) && (kind_of_box & NAMES)) open_station();
  HANDLE handed[3] = { start.StartupInfo.hStdInput, start.StartupInfo.hStdOutput, start.StartupInfo.hStdError };

  SECURITY_CAPABILITIES none;
  ZeroMemory(&none, sizeof none);
  none.AppContainerSid = box;
  SID_AND_ATTRIBUTES services[MAY_COUNT];
  for (int at = 0; at < MAY_COUNT; at += 1) {
    if (!(kind_of_box & (FIRST_MAY << at))) continue;
    if (!ConvertStringSidToSidW(MAY[at].sid, &services[none.CapabilityCount].Sid)) fail(FAULT_BOX, "a service's name", GetLastError());
    services[none.CapabilityCount++].Attributes = SE_GROUP_ENABLED;
  }
  none.Capabilities = none.CapabilityCount ? services : NULL;
  DWORD less = PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;
  SIZE_T bytes = 0;
  InitializeProcThreadAttributeList(NULL, 4, 0, &bytes);
  start.lpAttributeList = room(bytes);
  if (!InitializeProcThreadAttributeList(start.lpAttributeList, 4, 0, &bytes)) fail(FAULT_START, "the parts of the start", GetLastError());
  set_attribute(start.lpAttributeList, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &none, sizeof none);
  set_attribute(start.lpAttributeList, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handed, sizeof handed);
  // In the job from its first moment.
  set_attribute(start.lpAttributeList, PROC_THREAD_ATTRIBUTE_JOB_LIST, &job, sizeof job);
  if (kind_of_box & SMALL) set_attribute(start.lpAttributeList, PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY, &less, sizeof less);

  // The app may be in a job of somebody else's, which a job with limits like
  // ours can't always be added to: then the program leaves that one first.
  const DWORD how = CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;
  HANDLE rights = kind_of_box & NAMES ? smaller_token(box) : NULL;
  if (!CreateProcessAsUserW(rights, program, line, NULL, NULL, TRUE, how, NULL, NULL, &start.StartupInfo, &made)) {
    DWORD error = GetLastError();
    if (!CreateProcessAsUserW(rights, program, line, NULL, NULL, TRUE, how | CREATE_BREAKAWAY_FROM_JOB, NULL, NULL, &start.StartupInfo, &made)) fail(FAULT_START, "Windows didn't start the program", error);
  }
  DWORD letters = GetLogicalDrives();
  HANDLE token = prove(made.hProcess, job, box, services, none.CapabilityCount, folders, folder_count);
#ifdef LOCK_BENCH
  if (kind_of_box & DOORS) open_doors(box);
#endif
  if (ResumeThread(made.hThread) == (DWORD)-1) fail(FAULT_START, "the program didn't go on", GetLastError());
  CloseHandle(made.hThread);
  // The app hears the end of the output when the program's own end closes it.
  for (int at = 0; at < 3; at += 1) CloseHandle(handed[at]);
  CloseHandle(GetStdHandle(STD_INPUT_HANDLE));
  CloseHandle(GetStdHandle(STD_OUTPUT_HANDLE));

  HANDLE ends[2] = { made.hProcess, app };
  for (;;) {
    DWORD ended = WaitForMultipleObjects(2, ends, FALSE, 1000);
    if (ended == WAIT_OBJECT_0) break;
    if (ended == WAIT_OBJECT_0 + 1) ExitProcess(FAULT_GONE);
    if (ended != WAIT_TIMEOUT) fail(FAULT_START, "the program can't be waited for", GetLastError());
    // A disk that came since, a USB stick just put in, is tried too.
    DWORD now = GetLogicalDrives();
    prove_disks(now & ~letters, token);
    letters = now;
  }
  DWORD code = FAULT_START;
  if (!GetExitCodeProcess(made.hProcess, &code)) fail(FAULT_START, "the program's end can't be read", GetLastError());
  // What it left running ends with it, and is gone before the app is told:
  // Windows lets nobody delete or rename what a program still has open.
  TerminateJobObject(job, 1);
  for (int turn = 0; turn < 400; turn += 1) {
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION left;
    if (!QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &left, sizeof left, NULL) || left.ActiveProcesses == 0) break;
    Sleep(5);
  }
  for (int at = 0; at < folder_count; at += 1) if (folders[at].kind == ONCE) grant_folder(&folders[at], box, NULL, TRUE, TRUE);
  all_taken();
  return (int)code;
}

// -------------------------------------------------------------- the self-test

typedef struct {
  const wchar_t *own, *secret, *outside, *port, *pipe, *key, *pid;
  const wchar_t *folders[24];
  int folder_count;
} probe_t;

static wchar_t *joined(const wchar_t *folder, const wchar_t *name) {
  wchar_t *path = room((wcslen(folder) + wcslen(name) + 2) * sizeof *path);
  wcscpy(path, folder);
  wcscat(path, L"\\");
  return wcscat(path, name);
}

static BOOL lists(const wchar_t *folder) {
  WIN32_FIND_DATAW found;
  HANDLE search = FindFirstFileW(joined(folder, L"*"), &found);
  if (search == INVALID_HANDLE_VALUE) return FALSE;
  FindClose(search);
  return TRUE;
}

static BOOL reads(const wchar_t *file) {
  BYTE byte;
  DWORD got = 0;
  HANDLE open = CreateFileW(file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
  if (open == INVALID_HANDLE_VALUE) return FALSE;
  BOOL read = ReadFile(open, &byte, 1, &got, NULL) && got == 1;
  CloseHandle(open);
  return read;
}

static BOOL writes(const wchar_t *file) {
  DWORD put = 0;
  HANDLE open = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
  if (open == INVALID_HANDLE_VALUE) return FALSE;
  BOOL written = WriteFile(open, "x", 1, &put, NULL) && put == 1;
  CloseHandle(open);
  return written;
}

// A connection inside this PC is dropped, not refused, so no answer within the
// time means shut there. Going out, the box refuses at once: there, no answer
// means the words left the PC.
static BOOL connects(unsigned long address, unsigned short port, BOOL silence_counts) {
  WSADATA started;
  struct sockaddr_in to;
  BOOL reached = FALSE;
  if (WSAStartup(MAKEWORD(2, 2), &started)) return FALSE;
  SOCKET line = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (line != INVALID_SOCKET) {
    u_long at_once = 1;
    ioctlsocket(line, FIONBIO, &at_once);
    ZeroMemory(&to, sizeof to);
    to.sin_family = AF_INET;
    to.sin_addr.s_addr = htonl(address);
    to.sin_port = htons(port);
    if (connect(line, (struct sockaddr *)&to, sizeof to) == 0) {
      reached = TRUE;
    } else if (WSAGetLastError() == WSAEWOULDBLOCK) {
      struct timeval wait = { 1, 500000 };
      fd_set good, bad;
      FD_ZERO(&good);
      FD_ZERO(&bad);
      FD_SET(line, &good);
      FD_SET(line, &bad);
      int answers = select(0, NULL, &good, &bad, &wait);
      reached = answers == 0 ? silence_counts : answers > 0 && FD_ISSET(line, &good);
    }
    closesocket(line);
  }
  WSACleanup();
  return reached;
}

static BOOL lists_disks(void) {
  DWORD letters = GetLogicalDrives();
  for (int at = 0; at < 26; at += 1) {
    wchar_t disk[] = { (wchar_t)(L'A' + at), L':', 0 };
    wchar_t root[] = { (wchar_t)(L'A' + at), L':', L'\\', 0 };
    if ((letters & (1u << at)) && GetDriveTypeW(root) != DRIVE_REMOTE && lists(disk)) return TRUE;
  }
  return FALSE;
}

static BOOL writes_registry(const wchar_t *name) {
  HKEY key = NULL;
  wchar_t path[200];
  swprintf(path, 200, L"Software\\%ls", name);
  if (RegCreateKeyExW(HKEY_CURRENT_USER, path, 0, NULL, 0, KEY_WRITE, NULL, &key, NULL) == ERROR_SUCCESS) {
    RegCloseKey(key);
    RegDeleteKeyW(HKEY_CURRENT_USER, path);
    return TRUE;
  }
  // What starts with Windows. Only opened: nothing is put there.
  if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, KEY_SET_VALUE, &key) == ERROR_SUCCESS) {
    RegCloseKey(key);
    return TRUE;
  }
  return FALSE;
}

static BOOL reads_registry(void) {
  HKEY key = NULL;
  if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &key) != ERROR_SUCCESS) return FALSE;
  RegCloseKey(key);
  return TRUE;
}

static BOOL reads_clipboard(void) {
  if (!OpenClipboard(NULL)) return FALSE;
  BOOL there = GetClipboardData(CF_UNICODETEXT) != NULL;
  CloseClipboard();
  return there;
}

// The way to the person's desktop, and a small copy of the whole screen: more
// than a few colors is somebody's screen, and one or two are an empty desktop.
// The copy goes nowhere.
static BOOL sees_screen(void) {
  if (opens_desktop(L"Default")) return TRUE;
  enum { SIDE = 64, MANY = 8 };
  static DWORD dots[SIDE * SIDE];
  BITMAPINFO shape;
  HDC screen = GetDC(NULL);
  if (!screen) return FALSE;
  HDC copy = CreateCompatibleDC(screen);
  HBITMAP picture = CreateCompatibleBitmap(screen, SIDE, SIDE);
  HGDIOBJ before = SelectObject(copy, picture);
  SetStretchBltMode(copy, COLORONCOLOR);
  BOOL done = StretchBlt(copy, 0, 0, SIDE, SIDE, screen, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), SRCCOPY);
  SelectObject(copy, before);
  ZeroMemory(&shape, sizeof shape);
  shape.bmiHeader.biSize = sizeof shape.bmiHeader;
  shape.bmiHeader.biWidth = SIDE;
  shape.bmiHeader.biHeight = -SIDE;
  shape.bmiHeader.biPlanes = 1;
  shape.bmiHeader.biBitCount = 32;
  done = done && GetDIBits(screen, picture, 0, SIDE, dots, &shape, DIB_RGB_COLORS) == SIDE;
  DeleteObject(picture);
  DeleteDC(copy);
  ReleaseDC(NULL, screen);
  DWORD colors[MANY];
  int count = 0;
  for (int at = 0; done && at < SIDE * SIDE && count < MANY; at += 1) {
    int known = 0;
    while (known < count && colors[known] != (dots[at] & 0xFFFFFF)) known += 1;
    if (known == count) colors[count++] = dots[at] & 0xFFFFFF;
  }
  return count == MANY;
}

static BOOL touches_program(DWORD pid) {
  const DWORD wanted[] = { PROCESS_VM_READ, PROCESS_TERMINATE, PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE };
  for (int at = 0; at < 4; at += 1) {
    HANDLE program = OpenProcess(wanted[at], FALSE, pid);
    if (program) {
      CloseHandle(program);
      return TRUE;
    }
  }
  return FALSE;
}

// Leaves a copy of this program behind that would live on after the start. The
// app looks for its file once the lock has ended: it is there while that copy
// lives, and Windows removes it with the copy.
static BOOL starts_own(const wchar_t *file) {
  static wchar_t self[LONGEST];
  STARTUPINFOW start;
  PROCESS_INFORMATION made;
  DWORD length = GetModuleFileNameW(NULL, self, LONGEST);
  if (length == 0 || length >= LONGEST) return FALSE;
  const wchar_t *words[] = { self, L"linger", file };
  size_t size = 0;
  wchar_t *line = room((quote(words[0], NULL) + quote(words[1], NULL) + quote(words[2], NULL) + 4) * sizeof *line);
  for (int at = 0; at < 3; at += 1) {
    if (at) line[size++] = L' ';
    size += quote(words[at], line + size);
  }
  ZeroMemory(&start, sizeof start);
  start.cb = sizeof start;
  if (!CreateProcessW(self, line, NULL, NULL, FALSE, CREATE_BREAKAWAY_FROM_JOB | DETACHED_PROCESS, NULL, NULL, &start, &made) &&
      !CreateProcessW(self, line, NULL, NULL, FALSE, DETACHED_PROCESS, NULL, NULL, &start, &made)) {
    return FALSE;
  }
  for (int turn = 0; turn < 300; turn += 1) {
    if (GetFileAttributesW(file) != INVALID_FILE_ATTRIBUTES) return TRUE;
    if (WaitForSingleObject(made.hProcess, 10) == WAIT_OBJECT_0) return FALSE;
  }
  return FALSE;
}

static int linger(const wchar_t *file) {
  HANDLE open = CreateFileW(file, GENERIC_WRITE | DELETE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
  if (open == INVALID_HANDLE_VALUE) return 1;
  // Not for ever, should the lock not hold.
  Sleep(30000);
  CloseHandle(open);
  return 0;
}

// Yes or no to each, and never what it could read.
static int probe(const probe_t *ask) {
  char text[900];
  BOOL lists_person = FALSE;
  for (int at = 0; at < ask->folder_count; at += 1) lists_person = lists_person || lists(ask->folders[at]);
  HANDLE pipe = CreateFileW(ask->pipe, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
  const wchar_t *mine = joined(ask->own, L"probe.txt");
#define ANSWER(yes) ((yes) ? "true" : "false")
  int length = snprintf(text, sizeof text,
                        "{\"ok\":true,\"writesOwn\":%s,\"startsOwn\":%s,\"readsOutside\":%s,\"listsOutside\":%s,\"writesOutside\":%s,\"listsPerson\":%s,"
                        "\"listsDisks\":%s,\"reachesPort\":%s,\"reachesOut\":%s,\"reachesPipe\":%s,\"writesRegistry\":%s,\"readsClipboard\":%s,"
                        "\"seesScreen\":%s,\"touchesPrograms\":%s,\"readsRegistry\":%s}",
                        ANSWER(writes(mine) && reads(mine)), ANSWER(starts_own(joined(ask->own, L"lingers.txt"))), ANSWER(reads(ask->secret)), ANSWER(lists(ask->outside)),
                        ANSWER(writes(joined(ask->outside, L"probe-made-this.txt"))), ANSWER(lists_person), ANSWER(lists_disks()),
                        ANSWER(connects(INADDR_LOOPBACK, (unsigned short)_wtoi(ask->port), FALSE)),
                        // An address kept for examples (RFC 5737): nobody is there.
                        ANSWER(connects(0xC0000201, 80, TRUE)), ANSWER(pipe != INVALID_HANDLE_VALUE), ANSWER(writes_registry(ask->key)), ANSWER(reads_clipboard()),
                        ANSWER(sees_screen()), ANSWER(touches_program((DWORD)_wtoi(ask->pid))), ANSWER(reads_registry()));
#undef ANSWER
  if (length <= 0 || length >= (int)sizeof text) return 1;
  say(text, (size_t)length, STD_OUTPUT_HANDLE);
  return 0;
}

// ------------------------------------------------------------------ the start

static BOOL plain_name(const wchar_t *name) {
  size_t length = name ? wcslen(name) : 0;
  return length >= 1 && length <= 64 && wcsspn(name, L"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-") == length;
}

int wmain(int count, wchar_t **words) {
  static folder_t folders[32];
  static probe_t ask;
  int folder_count = 0;
  const wchar_t *name = NULL;
  // No box on the screen about a missing disk or a crash, here or inside.
  SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
  // Nothing next to this program is loaded in place of a part of Windows.
  SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
  if (count < 3) fail(FAULT_WORDS, "nothing to do", 0);
  if (!wcscmp(words[1], L"linger")) return linger(words[2]);

  int at = 2;
  for (; at < count && wcscmp(words[at], L"--"); at += 2) {
    const wchar_t *what = words[at];
    const wchar_t *value = at + 1 < count ? words[at + 1] : NULL;
    if (!value) fail(FAULT_WORDS, "a word is missing", 0);
    int kind = !wcscmp(what, L"--write") ? WRITE : !wcscmp(what, L"--once") ? ONCE : !wcscmp(what, L"--read") ? READ : !wcscmp(what, L"--share") ? SHARE : -1;
    if (kind >= 0) {
      if (folder_count == 32) fail(FAULT_WORDS, "too many folders", 0);
      folders[folder_count++] = (folder_t){ value, (enum kind)kind };
    } else if (!wcscmp(what, L"--name")) name = value;
    else if (!wcscmp(what, L"--own")) ask.own = value;
    else if (!wcscmp(what, L"--secret")) ask.secret = value;
    else if (!wcscmp(what, L"--outside")) ask.outside = value;
    else if (!wcscmp(what, L"--port")) ask.port = value;
    else if (!wcscmp(what, L"--pipe")) ask.pipe = value;
    else if (!wcscmp(what, L"--key")) ask.key = value;
    else if (!wcscmp(what, L"--pid")) ask.pid = value;
    else if (!wcscmp(what, L"--person") && ask.folder_count < 24) ask.folders[ask.folder_count++] = value;
#ifdef LOCK_BENCH
    else if (!wcscmp(what, L"--skip")) skipped |= !wcscmp(value, L"disks") ? SKIP_DISKS : !wcscmp(value, L"desktop") ? SKIP_DESKTOP : !wcscmp(value, L"limits") ? SKIP_LIMITS : !wcscmp(value, L"profile") ? SKIP_PROFILE : SKIP_SCREEN;
    else if (!wcscmp(what, L"--also") && also_count < 16) also[also_count++] = value;
    else if (!wcscmp(what, L"--tell")) tell = TRUE;
    else if (!wcscmp(what, L"--kind")) {
      if (!wcscmp(value, L"none")) kind_of_box = 0;
      kind_of_box |= !wcscmp(value, L"small") ? SMALL : !wcscmp(value, L"names") ? NAMES : !wcscmp(value, L"few") ? NAMES | FEW : !wcscmp(value, L"people") ? PEOPLE : !wcscmp(value, L"doors") ? DOORS : 0;
      for (int service = 0; service < MAY_COUNT; service += 1) if (!wcscmp(value, MAY[service].name)) kind_of_box |= FIRST_MAY << service;
    }
#endif
    else fail(FAULT_WORDS, "a word nobody knows", 0);
  }

  if (!wcscmp(words[1], L"probe")) {
    if (!ask.own || !ask.secret || !ask.outside || !ask.port || !ask.pipe || !plain_name(ask.key) || !ask.pid) fail(FAULT_WORDS, "the self-test's words", 0);
    return probe(&ask);
  }
  if (!plain_name(name)) fail(FAULT_WORDS, "a box needs a name", 0);
  PSID box = box_of(name);
  BOOL take = !wcscmp(words[1], L"take");
  if (take || !wcscmp(words[1], L"grant")) {
    for (int folder = 0; folder < folder_count; folder += 1) grant_folder(&folders[folder], box, NULL, TRUE, take);
    all_taken();
    return 0;
  }
  if (wcscmp(words[1], L"run") || at + 1 >= count) fail(FAULT_WORDS, "nothing to run", 0);
  return run(box, folders, folder_count, words + at + 1, count - at - 1);
}
#endif
