"""Check the structure and record limits of a completed NetGuard PCAP."""
import struct
import sys


def check(stream):
    header = stream.read(24)
    endian = {bytes.fromhex("d4c3b2a1"): "<", bytes.fromhex("a1b2c3d4"): ">"}.get(header[:4])
    if not endian or len(header) != 24:
        raise ValueError("нет полного заголовка PCAP с микросекундными метками")
    major, minor, _, _, snap, link = struct.unpack(endian + "HHIIII", header[4:])
    if (major, minor, link) != (2, 4, 1):
        raise ValueError("ожидается Ethernet PCAP версии 2.4")
    count = longest = 0
    while record := stream.read(16):
        count += 1
        if count > 50000 or len(record) != 16:
            raise ValueError(f"превышен лимит или неполный заголовок записи {count}")
        _, usec, length, original = struct.unpack(endian + "IIII", record)
        if usec >= 1000000 or not 0 < length <= min(96, snap, original):
            raise ValueError(f"некорректная метка времени или длина записи {count}")
        if len(stream.read(length)) != length:
            raise ValueError(f"неполная запись {count}")
        longest = max(longest, length)
    if not count:
        raise ValueError("есть только заголовок PCAP, кадры отсутствуют")
    return count, longest


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Использование: python3 tools/check_pcap.py файл.pcap")
    try:
        with open(sys.argv[1], "rb") as stream:
            count, longest = check(stream)
    except (OSError, ValueError) as error:
        sys.exit(f"Проверка не пройдена: {error}")
    print(f"PCAP корректен. Кадров: {count}. Максимальная сохранённая длина: {longest} байт.")
