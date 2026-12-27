"""
ARP Guard — детектор ARP-спуфинга.

Каждые несколько секунд читает ARP-таблицу компьютера (команда `arp -a`)
и предупреждает, если:
  1) MAC-адрес шлюза (роутера) изменился — признак ARP-спуфинга;
  2) один и тот же MAC-адрес стоит у нескольких IP — тоже подозрительно.

Запуск:  python arp_guard.py --gateway 192.168.1.1
Остановить: Ctrl+C
"""

import argparse
import re
import subprocess
import time
from datetime import datetime

# Строка ARP-таблицы: IP-адрес и MAC-адрес (Windows: aa-bb-cc..., Linux/Mac: aa:bb:cc...)
LINE_RE = re.compile(
    r"(\d{1,3}(?:\.\d{1,3}){3}).*?([0-9a-fA-F]{1,2}(?:[-:][0-9a-fA-F]{1,2}){5})"
)

# Эти MAC-адреса служебные (бродкаст и мультикаст), их пропускаем
IGNORED_PREFIXES = ("ff-ff-ff-ff-ff-ff", "01-00-5e", "33-33")


def normalize_mac(mac: str) -> str:
    """Приводим MAC к одному виду: aa-bb-cc-dd-ee-ff."""
    parts = re.split(r"[-:]", mac.lower())
    return "-".join(p.zfill(2) for p in parts)


def read_arp_table() -> dict:
    """Возвращает словарь {IP: MAC} из вывода `arp -a`."""
    output = subprocess.run(
        ["arp", "-a"], capture_output=True, text=True, errors="ignore"
    ).stdout
    table = {}
    for line in output.splitlines():
        match = LINE_RE.search(line)
        if not match:
            continue
        ip, mac = match.group(1), normalize_mac(match.group(2))
        if mac.startswith(IGNORED_PREFIXES):
            continue
        table[ip] = mac
    return table


def find_duplicates(table: dict) -> dict:
    """Ищет MAC-адреса, которые стоят у нескольких IP."""
    by_mac = {}
    for ip, mac in table.items():
        by_mac.setdefault(mac, []).append(ip)
    return {mac: ips for mac, ips in by_mac.items() if len(ips) > 1}


def log(message: str) -> None:
    now = datetime.now().strftime("%H:%M:%S")
    print(f"[{now}] {message}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Детектор ARP-спуфинга")
    parser.add_argument("--gateway", required=True, help="IP шлюза, например 192.168.1.1")
    parser.add_argument("--interval", type=int, default=5, help="Пауза между проверками, сек")
    args = parser.parse_args()

    table = read_arp_table()
    gateway_mac = table.get(args.gateway)
    if gateway_mac is None:
        log(f"Шлюза {args.gateway} нет в ARP-таблице. Сделайте ping {args.gateway} и запустите снова.")
        return

    log(f"Запомнил шлюз: {args.gateway} = {gateway_mac}")
    log("Слежу за сетью... (Ctrl+C — выход)")

    try:
        while True:
            time.sleep(args.interval)
            table = read_arp_table()

            current = table.get(args.gateway)
            if current and current != gateway_mac:
                log(f"ТРЕВОГА! MAC шлюза изменился: {gateway_mac} -> {current}. Возможен ARP-спуфинг!")
                gateway_mac = current

            for mac, ips in find_duplicates(table).items():
                log(f"Подозрительно: MAC {mac} у нескольких IP: {', '.join(ips)}")
    except KeyboardInterrupt:
        log("Остановлено.")


if __name__ == "__main__":
    main()
