#include "audit/audit_internal.h"

using namespace std;
using namespace audit_internal;

namespace audit_internal
{
string ipv4(const unsigned char* bytes)
{
    char text[INET_ADDRSTRLEN]{};
    return inet_ntop(AF_INET, bytes, text, sizeof text) ? text : "";
}

string mac_text(const unsigned char* bytes)
{
    char text[18]{};
    snprintf(text,
             sizeof text,
             "%02x:%02x:%02x:%02x:%02x:%02x",
             bytes[0],
             bytes[1],
             bytes[2],
             bytes[3],
             bytes[4],
             bytes[5]);
    return text;
}

string clean_text(const unsigned char* bytes, size_t length)
{
    string text;
    for (size_t i = 0; i < length && i < 100; ++i)
    {
        unsigned char c = bytes[i];
        if (c == '\r' || c == '\n')
            break;
        text += c >= 32 && c <= 126 ? char(c) : '?';
    }
    return text;
}

uint16_t be16(const unsigned char* p)
{
    return (uint16_t(p[0]) << 8) | p[1];
}

bool dns_name(const unsigned char* data, size_t size, size_t& offset, string& name)
{
    size_t cursor = offset;
    bool jumped = false;
    name.clear();
    for (int labels = 0; labels < 128 && cursor < size; ++labels)
    {
        const unsigned count = data[cursor++];
        if ((count & 0xc0) == 0xc0)
        {
            if (cursor >= size)
                return false;
            const size_t target = ((count & 0x3fu) << 8) | data[cursor++];
            if (target >= cursor - 2)
                return false;
            if (!jumped)
                offset = cursor;
            jumped = true;
            cursor = target;
        }
        else
        {
            if (count > 63 || count > size - cursor || name.size() + count + 1 > 254)
                return false;
            if (count == 0)
            {
                if (!jumped)
                    offset = cursor;
                return true;
            }
            if (!name.empty())
                name += '.';
            const string label = clean_text(data + cursor, count);
            if (label.size() != count)
                return false;
            name += label;
            cursor += count;
        }
    }
    return false;
}

string cdp_address(const unsigned char* value, size_t length)
{
    if (length < 12)
        return "";
    size_t pos = 4; // address count
    if (pos + 2 > length)
        return "";
    unsigned protocol_length = value[pos + 1];
    if (pos + 2 + protocol_length + 2 > length)
        return "";
    bool ipv4_protocol = value[pos] == 1 && protocol_length == 1 && value[pos + 2] == 0xcc;
    pos += 2 + protocol_length;
    unsigned address_length = be16(value + pos);
    pos += 2;
    if (ipv4_protocol && address_length == 4 && pos + 4 <= length)
        return ipv4(value + pos);
    return "";
}
} // namespace audit_internal
