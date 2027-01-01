// SPDX-License-Identifier: AGPL-3.0-or-later
// What an exception cleans up: objects with destructors, and calls inside a function that may not throw, written in line.

struct Lock {
    long long* at;
    long long was;
    Lock(long long* p, int how);
    ~Lock();
};

void Release(long long handle);
void Use(Lock* lock, long long n);
long long Ask(void* any, long long n);

// its destructor is written in line on the way out, and stands on its own for an exception
struct Handle {
    long long value;
    long long kind;
    Handle(long long a, long long b);
    ~Handle()
    {
        if (value != 0)
            Release(value);
    }
};

// nothing of its destructor is left on the way out
extern const long long Tables[2];

struct Stream {
    const long long* table;
    long long to;
    explicit Stream(long long n) : table(Tables + 1), to(n) {}
    ~Stream() { table = Tables; }
};

void Write(Stream* sink, long long n);

__declspec(noinline) void Locked(long long* p, long long n)
{
    Lock lock(p, 3);
    Use(&lock, n);
}

__declspec(noinline) long long Handled(long long a, long long b)
{
    Handle h(a, 7);
    Ask(&h, b);
    return b;
}

__declspec(noinline) void Streamed(long long to, long long n)
{
    Stream s(to);
    Write(&s, n);
}

__declspec(noinline) long long Returned(long long to, long long n)
{
    Stream s(to);
    return Ask(&s, n);
}

__forceinline void Quietly(long long handle) noexcept { Release(handle); }

__declspec(noinline) void Closed(const long long* p) { Quietly(p[1]); }

__declspec(noinline) void Ended(long long* p) noexcept
{
    Release(p[0]);
    p[0] = 0;
}

// the last of the file's cleanups, whose end nothing in the image shows: not one that is looked at
__declspec(noinline) void Unseen(long long to, long long n)
{
    Stream s(to + 1);
    Write(&s, n);
}
