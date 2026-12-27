#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import base64
import json
import re
from pathlib import Path

ORIG_DIR = Path("1_ws2_orig")
JSON_DIR = Path("2_json_work")
SPEAKERS_FILE = Path("speakers.json")

CHAR_BLOCK = re.compile(rb"char\x00([^\x00]*)\x00")
LC_MARKER = b"%LC"

INITIAL_SPEAKERS = {
    "Kotori": "Котори",
    "Ageha": "Агэха",
    "Aoi": "Аой",
    "Asa": "Аса",
    "Yoru": "Ёру",
    "Hotaru": "Хотару",
    "Amane": "Аманэ",
    "Tobioka": "Тобиока",
    "Kanako": "Канако",
    "Akari": "Акари",
    "Masatsugu": "Масацугу",
}


def decode_bytes(raw: bytes) -> tuple[str, str]:
    try:
        return raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        try:
            return raw.decode("cp932"), "cp932"
        except UnicodeDecodeError:
            return raw.decode("utf-8", errors="backslashreplace"), "escaped"


def extract_speakers(data: bytes) -> dict[int, tuple[str, int]]:
    speakers = {}
    pos = 0
    while True:
        lc_pos = data.find(LC_MARKER, pos)
        if lc_pos < 0:
            break
        pos = lc_pos + 1

        name_start = lc_pos + 3
        name_end = data.find(b"\x00", name_start)
        if name_end < 0 or name_end + 1 >= len(data):
            continue

        if data[name_end + 1 : name_end + 2] != b"\x14":
            continue

        char_pos = name_end + 6
        if data[char_pos : char_pos + 5] == b"char\x00":
            speaker_name, _ = decode_bytes(data[name_start:name_end])
            speakers[char_pos] = (speaker_name, lc_pos)

    return speakers


def extract_choices(data: bytes) -> list[dict]:
    """Находит варианты выбора в опкоде 0x0F движка AdvHD (внешние скрипты и внутренние прыжки)."""
    choices = []
    size = len(data)
    for pos in range(16, size - 16):
        if data[pos] != 0x0F:
            continue
        count = data[pos + 1]
        if not (2 <= count <= 6):
            continue

        cur = pos + 2
        parsed = []
        valid = True
        for idx in range(1, count + 1):
            if cur + 4 >= size:
                valid = False
                break
            text_start = cur + 2
            text_end = data.find(b"\x00", text_start)
            if text_end <= text_start or text_end - text_start > 160:
                valid = False
                break
            raw_text = data[text_start:text_end]
            if any(b < 0x20 for b in raw_text):
                valid = False
                break
            # Отсекаем системные команды движка (вывод спрайтов char/charYOR и т.п.)
            if raw_text == b"char" or raw_text.startswith(b"char") or b"%" in raw_text:
                valid = False
                break

            if text_end + 7 > size:
                valid = False
                break

            # Внутренний прыжок 0x06 может стоять через 1 байт (text_end + 2) или через 3 байта (text_end + 4)
            if data[text_end + 2] == 0x06:
                next_cur = text_end + 7
            elif text_end + 9 <= size and data[text_end + 4] == 0x06:
                next_cur = text_end + 9
            else:
                # Переход на внешний скрипт: <type:1B> <jump_type:1B> <pad:2B> <target_script\0>
                scr_start = text_end + 5
                scr_end = data.find(b"\x00", scr_start)
                if scr_end <= scr_start or scr_end - scr_start > 32:
                    valid = False
                    break
                next_cur = scr_end + 1


            text, codec = decode_bytes(raw_text)
            parsed.append({
                "index": idx,
                "payload_offset": text_start,
                "payload_length": text_end - text_start,
                "original": text,
                "translation": "",
                "codec": codec,
            })
            cur = next_cur

        if valid and len(parsed) == count:
            choices.extend(parsed)
    return choices


def process_file(ws2_path: Path, found_speakers: set[str]):
    data = ws2_path.read_bytes()
    speakers = extract_speakers(data)
    matches = list(CHAR_BLOCK.finditer(data))
    choices = extract_choices(data)

    if not matches and not choices:
        print(f"[Пропуск] {ws2_path.name}: нет текстовых блоков")
        return

    out_path = JSON_DIR / f"{ws2_path.stem}.json"

    # Если файл уже существует, не перезаписываем перевод, но добавляем секцию choices при её наличии
    if out_path.is_file():
        if choices:
            existing = json.loads(out_path.read_text(encoding="utf-8"))
            if not existing.get("choices"):
                existing["choices"] = choices
                out_path.write_text(json.dumps(existing, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                print(f"[Обновлён] {out_path.name}: добавлены варианты выбора ({len(choices)})")
                return
        print(f"[Пропуск] {out_path.name} уже существует (не перезаписываем)")
        return

    blocks = []
    for idx, m in enumerate(matches, start=1):
        char_offset = m.start()
        payload = m.group(1)
        text, codec = decode_bytes(payload)
        speaker_info = speakers.get(char_offset)
        sp_name = speaker_info[0] if speaker_info else None

        if sp_name:
            found_speakers.add(sp_name)

        blocks.append({
            "index": idx,
            "char_offset": char_offset,
            "payload_offset": m.start(1),
            "payload_length": len(payload),
            "speaker": sp_name,
            "lc_offset": speaker_info[1] if speaker_info else None,
            "original": text,
            "translation": "",
            "codec": codec,
            "payload_base64": base64.b64encode(payload).decode("ascii"),
        })

    out_data = {
        "source_file": ws2_path.name,
        "source_size": len(data),
        "block_count": len(blocks),
        "blocks": blocks,
    }
    if choices:
        out_data["choices"] = choices

    out_path.write_text(json.dumps(out_data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    extra = f", выборов: {len(choices)}" if choices else ""
    print(f"OK: {ws2_path.name} -> {out_path.name} (строк: {len(blocks)}{extra})")


def main():
    ORIG_DIR.mkdir(exist_ok=True)
    JSON_DIR.mkdir(exist_ok=True)

    files = sorted(ORIG_DIR.glob("*.ws2"))
    if not files:
        print(f"Положите .ws2 файлы в папку {ORIG_DIR}")
        return

    if SPEAKERS_FILE.is_file():
        speaker_dict = json.loads(SPEAKERS_FILE.read_text(encoding="utf-8"))
    else:
        speaker_dict = dict(INITIAL_SPEAKERS)

    found_speakers: set[str] = set()
    for f in files:
        process_file(f, found_speakers)

    new_count = 0
    for name in sorted(found_speakers):
        if name not in speaker_dict:
            speaker_dict[name] = ""
            new_count += 1

    SPEAKERS_FILE.write_text(json.dumps(speaker_dict, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"\nВыгрузка завершена! Словарь имён: {SPEAKERS_FILE} (всего имён: {len(speaker_dict)}, новых: {new_count})")


if __name__ == "__main__":
    main()
