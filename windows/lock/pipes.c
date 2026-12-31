// The two ends of a line between a program in the Windows lock and one it
// starts: what start.cjs gives Node for a child's stdin, stdout and stderr.
//
// Windows' pipes have names, and the place for a box's names is open to the
// box and to the person. The programs in the lock carry the name of the first
// only (lock.c, `smaller_token`), so no pipe with a name can be made there.
// One without a name needs no place. Windows' own CreatePipe makes such pairs,
// but none that Node can wait at without a thread, so this asks one floor
// below it for the same.
//
// It opens nothing that a program in the lock couldn't: it is loaded into one,
// and has that one's rights.
//
// `pipes.node`: loaded by Node, and gives it one function, `pair()`, with the
// numbers of two open files for an answer: the near end, for Node, and the far
// one, for the child. Node's own names are looked up in the program that loads
// it, so no file of Node's is needed to make it.

#ifndef UNICODE
#define UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#undef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <stdint.h>
#include <stdio.h>

// What is used of Node-API (node_api.h). Its first version has all of it, and
// no later one changes it.
typedef struct napi_env__ *napi_env;
typedef struct napi_value__ *napi_value;
typedef struct napi_callback_info__ *napi_callback_info;
typedef napi_value(__cdecl *napi_callback)(napi_env env, napi_callback_info info);

static int(__cdecl *create_function)(napi_env, const char *, size_t, napi_callback, void *, napi_value *);
static int(__cdecl *create_array)(napi_env, size_t, napi_value *);
static int(__cdecl *create_int32)(napi_env, int32_t, napi_value *);
static int(__cdecl *set_element)(napi_env, napi_value, uint32_t, napi_value);
static int(__cdecl *throw_error)(napi_env, const char *, const char *);
// An open file's number, as Node's own `fs` counts them.
static int(__cdecl *file_number)(HANDLE);

static NTSTATUS(NTAPI *create_named_pipe)(HANDLE *, ULONG, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, LARGE_INTEGER *);
static NTSTATUS(NTAPI *open_file)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG);

enum { OPEN_NEW = 2, WAITS = 0x20, NO_FOLDER = 0x40, NOBODY_FROM_ELSEWHERE = 2, ROOM = 65536 };

static napi_value failed(napi_env env, const char *step, unsigned long status) {
  char text[80];
  snprintf(text, sizeof text, "No line to a program: %s (%08lx)", step, status);
  throw_error(env, "EPIPE", text);
  return NULL;
}

static napi_value __cdecl pair(napi_env env, napi_callback_info info) {
  (void)info;
  UNICODE_STRING pipes, nameless = { 0, 0, NULL };
  OBJECT_ATTRIBUTES what;
  IO_STATUS_BLOCK answer;
  HANDLE all = NULL, near_end = NULL, far_end = NULL;
  // Each one's own rights, from the program's token: nothing is passed on to a
  // child by itself, Node hands the far end over.
  static wchar_t place[] = L"\\Device\\NamedPipe\\";
  pipes.Buffer = place;
  pipes.Length = sizeof place - sizeof *place;
  pipes.MaximumLength = sizeof place;
  InitializeObjectAttributes(&what, &pipes, OBJ_CASE_INSENSITIVE, NULL, NULL);
  NTSTATUS status = open_file(&all, GENERIC_READ | SYNCHRONIZE, &what, &answer, FILE_SHARE_READ | FILE_SHARE_WRITE, WAITS);
  if (status < 0) return failed(env, "the place for them", (unsigned long)status);

  LARGE_INTEGER patience;
  patience.QuadPart = -500000;
  InitializeObjectAttributes(&what, &nameless, 0, all, NULL);
  // One that is read and written both ways, as Node's own are.
  status = create_named_pipe(&near_end, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &what, &answer, FILE_SHARE_READ | FILE_SHARE_WRITE, OPEN_NEW, 0, NOBODY_FROM_ELSEWHERE, 0, 0, 1, ROOM, ROOM, &patience);
  CloseHandle(all);
  if (status < 0) return failed(env, "the near end", (unsigned long)status);

  // The far one waits at each word, as most programs expect of their streams.
  InitializeObjectAttributes(&what, &nameless, 0, near_end, NULL);
  status = open_file(&far_end, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &what, &answer, FILE_SHARE_READ | FILE_SHARE_WRITE, WAITS | NO_FOLDER);
  if (status < 0) {
    CloseHandle(near_end);
    return failed(env, "the far end", (unsigned long)status);
  }

  const HANDLE ends[] = { near_end, far_end };
  napi_value both = NULL, number = NULL;
  if (create_array(env, 2, &both)) return NULL;
  for (uint32_t at = 0; at < 2; at += 1) {
    const int file = file_number(ends[at]);
    // Out of numbers. The first one's is lost with it: Node is at its end then.
    if (file < 0) {
      CloseHandle(ends[at]);
      if (at == 0) CloseHandle(ends[1]);
      return failed(env, "no number is free", 0);
    }
    if (create_int32(env, file, &number) || set_element(env, both, at, number)) return NULL;
  }
  return both;
}

__declspec(dllexport) napi_value __cdecl napi_register_module_v1(napi_env env, napi_value exports) {
  // The program that loads this is Node itself, whatever its file is called.
  const HMODULE node = GetModuleHandleW(NULL), system = GetModuleHandleW(L"ntdll.dll");
  napi_value made = NULL;
  *(FARPROC *)&throw_error = GetProcAddress(node, "napi_throw_error");
  *(FARPROC *)&create_function = GetProcAddress(node, "napi_create_function");
  *(FARPROC *)&create_array = GetProcAddress(node, "napi_create_array_with_length");
  *(FARPROC *)&create_int32 = GetProcAddress(node, "napi_create_int32");
  *(FARPROC *)&set_element = GetProcAddress(node, "napi_set_element");
  *(FARPROC *)&file_number = GetProcAddress(node, "uv_open_osfhandle");
  *(FARPROC *)&create_named_pipe = GetProcAddress(system, "NtCreateNamedPipeFile");
  *(FARPROC *)&open_file = GetProcAddress(system, "NtOpenFile");
  if (!throw_error) return exports;
  if (!create_function || !create_array || !create_int32 || !set_element || !file_number || !create_named_pipe || !open_file) return failed(env, "this Node or this Windows lacks a part", 0);
  if (create_function(env, "pair", 4, pair, NULL, &made)) return NULL;
  return made;
}
