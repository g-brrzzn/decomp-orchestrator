// SPDX-License-Identifier: AGPL-3.0-or-later
// Forms of writing that change the bytes and not what is done: a string's length, a call's result among the arguments
// of another call, and eight bytes of two floating values copied.

extern "C" unsigned long long strlen(const char*);

void Write(void* sink, const char* text, unsigned long long size);
const char* Value(void* attribute);
bool Parse(const char* text, int* out);

struct Pair {
    float x, y;
};

struct Joint {
    long long head[4];
    Pair anchor;
};

extern "C" __declspec(noinline) void Print(void* sink, const char* text)
{
    Write(sink, text, strlen(text));
}

extern "C" __declspec(noinline) int Query(char* element, int* out)
{
    const char* value = Value(element + 32);
    return Parse(value, out) ? 0 : 2;
}

extern "C" __declspec(noinline) Pair* Anchor(const Joint* joint, Pair* out)
{
    *out = joint->anchor;
    return out;
}

// written without a branch, by a mask made of the condition (`neg`, `sbb`)
extern "C" __declspec(noinline) int Chosen(const int* p) { return *p ? 16 : 0; }
extern "C" __declspec(noinline) int Otherwise(const int* p) { return *p ? 0 : 16; }
extern "C" __declspec(noinline) int Either(const int* p) { return *p ? 40 : 7; }
extern "C" __declspec(noinline) const int* Kept(const int* p, const int* q) { return p[1] ? q : 0; }
extern "C" __declspec(noinline) int Mask(const int* p) { return *p ? -1 : 0; }

struct Flags {
    void* owner;
    unsigned char open, dirty;
};

extern "C" __declspec(noinline) void Cleared(Flags* f, void* owner)
{
    f->owner = owner;
    f->open = 1;
    f->dirty = 0;
}
