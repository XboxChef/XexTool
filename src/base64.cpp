// base64.cpp - the base64 encoder behind -x's <GameIcon>. Rewritten by hand from XexTool v6.3.
//
// The original writes through a std::ostream_iterator<char>(out, lineBreak) passed by value. The other
// functions IDA named Base64Encode__* are that library code, not rewritten: 004037A0 operator<<(ostream&,
// char), 004039D0 operator<<(ostream&, const char *), 00402FF0/00403080 ostream::sentry, 00403340 _Osfx,
// 00402E20 ostream::flush, 00445301/0044530A the stream buffer's lock and unlock.
#include <iterator>
#include <ostream>
#include "xextool.h"

// 004555E0. In the exe the 64 letters run straight into the decoding table (no terminator), so
// tools/check_strings.py reports this one literal; the letters are checked to match byte for byte.
static const char kBase64Alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// 00403560. Base64 of [begin, end) with "=" padding and "\r\n" once a line reaches 76 characters (tested
// after each group of 3 input bytes). The iterator puts lineBreak after every character it writes, CR, LF
// and "=" included; the only caller passes nullptr. In v6.3's library the iterator also checks the stream
// after each write and stops the program (invalid-parameter handler) if it has failed.
void Base64Encode(const uint8_t *begin, const uint8_t *end, const char *lineBreak, std::ostream &out)
{
    std::ostream_iterator<char> it(out, lineBreak);
    const uint8_t *p = begin;
    int column = 0;
    int count;
    do {
        uint32_t bits = 0;
        for (count = 0; count < 3 && p != end; ++count)
            bits = (bits << 8) + *p++;
        int bitCount = 8 * count;
        if (bitCount > 0) {
            column += (unsigned)(bitCount - 1) / 6 + 1;
            do {
                bitCount -= 6;
                uint32_t sextet = bitCount >= 0 ? bits >> bitCount : bits << -bitCount;
                *it++ = kBase64Alphabet[sextet & 0x3F];
            } while (bitCount > 0);
        }
        if (column >= 76) {
            *it++ = '\r';
            *it++ = '\n';
            column = 0;
        }
    } while (count == 3);
    if (count > 0 && count < 3) {
        for (int pad = 3 - count; pad != 0; --pad)
            *it++ = '=';
    }
}
