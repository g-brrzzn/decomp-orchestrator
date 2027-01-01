// SPDX-License-Identifier: AGPL-3.0-or-later
// What the frame holds: arguments past the registers, given and taken, objects whose address leaves, a switch, a call
// that never returns, a structure moved whole.

struct Pair {
    long long a;
    long long b;
};

extern "C" __declspec(noinline) int Six(int a, int b, int c, int d, int e, int f)
{
    return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f;
}

extern "C" __declspec(noinline) int CallsSix(int a, int b)
{
    return Six(a, b, 3, 4, b, a) * 2;
}

extern "C" __declspec(noinline) void Fill(int* p, int n)
{
    for (int i = 0; i < n; i++) {
        p[i] = i * n;
    }
}

extern "C" __declspec(noinline) int OneLocal(int n)
{
    int x;
    Fill(&x, 1);
    return x + n;
}

extern "C" __declspec(noinline) int LocalArray(int n)
{
    int v[8];
    Fill(v, 8);
    return v[n & 7];
}

extern "C" __declspec(noinline) void Read(Pair* p, int n)
{
    p->a += n;
    p->b -= n;
}

extern "C" __declspec(noinline) long long LocalStruct(int n)
{
    Pair p;
    p.a = n;
    p.b = 7;
    Read(&p, n);
    return p.a * p.b;
}

extern "C" __declspec(noinline) void Copy(Pair* to, const Pair* from)
{
    *to = *from;
}

extern "C" __declspec(noinline) int Choose(int k, int x)
{
    switch (k) {
    case 0: return Six(x, 1, 1, 1, 1, 1);
    case 1: return x * 3;
    case 2: return x - 7;
    case 3: return x ^ 0x55;
    case 4: return x / 3;
    case 5: return x << 4;
    default: return -1;
    }
}

__declspec(noreturn) __declspec(noinline) void Stop(int code)
{
    for (;;) {
        *reinterpret_cast<volatile int*>(0x1000) = code;
    }
}

extern "C" __declspec(noinline) int OrStop(int x)
{
    if (x < 0) {
        Stop(x);
    }
    return x * 5;
}

extern "C" __declspec(noinline) float Greater(float a, float b)
{
    return a > b ? a : b;
}

extern "C" double fabs(double);

extern "C" __declspec(noinline) float Size(float a)
{
    return (float)fabs(a);
}

extern "C" __declspec(noinline) float Turned(const float* p)
{
    return -*p;
}

extern "C" __declspec(noinline) float Nothing(const Pair*)
{
    return 0.0f;
}

extern "C" __declspec(noinline) bool Flag(const unsigned char* p)
{
    return (p[4] & 2) == 2;
}

extern "C" __declspec(noinline) int Kind(const unsigned char* p)
{
    return p[8] & 15;
}

extern "C" __declspec(noinline) int KindOr(const unsigned char* p, int other)
{
    int k = Kind(p);
    return k == 0 ? other : k - 3;
}

extern "C" __declspec(noinline) bool Noted(unsigned char* p, int v)
{
    bool big = v > 3;
    p[1] = big;
    return big;
}

extern "C" __declspec(noinline) bool NotedIf(unsigned char* p, int v)
{
    if (!p)
        return false;
    return Noted(p + 4, v);
}

struct Spot { float x, y; };

extern "C" __declspec(noinline) Spot Between(const Spot& a, const Spot& b)
{
    Spot s;
    s.x = a.x - b.x;
    s.y = a.y - b.y;
    return s;
}

struct Visitor {
    virtual bool visit(const void* n);
    virtual bool leave(int code);
};

extern "C" __declspec(noinline) bool Visited(const void* n, Visitor* v)
{
    return v->visit(n);
}

extern "C" __declspec(noinline) bool Last(Visitor* v)
{
    return v->leave(7);
}

struct Owner {
    virtual void drop(void* p);
    virtual void take(void* p, long long n);
    void** items;
    int count;
};

struct Node {
    Owner* pool;
    Node* parent;
    Node* first;
    Owner* list;
};

extern "C" __declspec(noinline) void Dropped(Node* n)
{
    if (n->parent) {
        if (n->parent->first == n)
            n->parent->first = 0;
        n->parent = 0;
    } else {
        Owner* o = n->list;
        for (int k = 0; k < o->count; ++k) {
            if (o->items[k] == n) {
                o->items[k] = o->items[o->count - 1];
                --o->count;
                break;
            }
        }
    }
    n->pool->drop(n);
}

extern "C" __declspec(noinline) void Handed(Owner* o, void* p, long long n)
{
    if (o->count)
        o->take(p, n);
    else
        o->take(p, 9);
}

extern "C" __declspec(noinline) void Crossed(Spot* r, const Spot* a, float s)
{
    float y = s * a->x;
    r->x = s * a->y;
    r->y = y;
}

extern "C" const int kNames[40] = {3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3, 2, 3, 8, 4, 6, 2, 6, 4, 3, 3, 8, 3, 2, 7, 9, 5, 0, 2, 8, 8, 4, 1, 9, 7};

extern "C" __declspec(noinline) void AllNames(Pair* p)
{
    for (int i = 0; i < 40; i++) {
        Read(p, kNames[i]);
        p->a = i + 1;
    }
}

struct Box { Spot lower, upper; };

extern "C" __declspec(noinline) void Swapped(Box* to, const Box* from)
{
    Spot s;
    s.x = from->upper.y;
    s.y = from->upper.x;
    to->lower = s;
    to->upper = from->lower;
}

extern "C" __declspec(noinline) void Joined(Box* to, const Spot* a, const Spot* b)
{
    Spot s;
    s.x = a->x < b->x ? a->x : b->x;
    s.y = a->y < b->y ? a->y : b->y;
    to->lower = s;
}

extern "C" __declspec(noinline) double Whole(const double* p, bool* ok)
{
    double v = *p;
    if (ok)
        *ok = v > 1.0;
    return v;
}

struct Page { Page* next; };
struct Pages { long long used; Page* first; };

extern "C" void (*release)(void*) = 0;

extern "C" __declspec(noinline) void Emptied(Pages* all)
{
    Page* p = all->first;
    while (p) {
        Page* next = p->next;
        release(p);
        p = next;
    }
    release(all);
}

extern "C" __declspec(noinline) void Silent(void* p)
{
    release(p);
}

extern "C" int Thrown(Pair* p);          // never comes back (never.cpp), which this file does not know

extern "C" __declspec(noinline) int Option(Pair* p, int n)
{
    for (int i = 0; i < n; i++) {
        if (p[i].a == 7)
            return i;
    }
    return Thrown(p);
}

extern "C" __declspec(noinline) int UsesOption(Pair* p, const int* table)
{
    p->b = 1;
    return table[Option(p, 3)];
}
