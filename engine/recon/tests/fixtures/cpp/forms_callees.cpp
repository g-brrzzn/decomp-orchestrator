// SPDX-License-Identifier: AGPL-3.0-or-later
// What forms.cpp calls, in a file of its own so that nothing of it is known where it is called.

extern "C" volatile long long Seen = 0;

__declspec(noinline) void Write(void* sink, const char* text, unsigned long long size)
{
    *static_cast<long long*>(sink) = text[0] + static_cast<long long>(size);
}

__declspec(noinline) const char* Value(void* attribute)
{
    return static_cast<const char*>(attribute) + Seen;
}

__declspec(noinline) bool Parse(const char* text, int* out)
{
    *out = text[0];
    return *out != 0;
}
