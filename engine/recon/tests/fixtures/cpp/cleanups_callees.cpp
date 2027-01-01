// SPDX-License-Identifier: AGPL-3.0-or-later
// What cleanups.cpp calls, in a file of its own so that nothing of it is known where it is called.

extern "C" volatile long long Last = 0;

struct Lock {
    long long* at;
    long long was;
    Lock(long long* p, int how);
    ~Lock();
};

struct Handle {
    long long value;
    long long kind;
    Handle(long long a, long long b);
};

struct Stream;
extern const long long Tables[2] = {1, 2};

__declspec(noinline) Lock::Lock(long long* p, int how) : at(p), was(*p) { *p = how; }
__declspec(noinline) Lock::~Lock() { *at = was; }
__declspec(noinline) Handle::Handle(long long a, long long b) : value(a), kind(b) {}
__declspec(noinline) void Release(long long handle) { Last = handle; }
__declspec(noinline) void Use(Lock* lock, long long n) { *lock->at = n; }
__declspec(noinline) long long Ask(void* any, long long n) { return static_cast<long long*>(any)[0] + n; }
__declspec(noinline) void Write(Stream* sink, long long n) { reinterpret_cast<long long*>(sink)[1] += n; }
