#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import json
import re
import struct
import textwrap
from pathlib import Path

ORIG_DIR = Path("1_ws2_orig")
JSON_DIR = Path("2_json_work")
READY_DIR = Path("3_ws2_ready")
SPEAKERS_FILE = Path("speakers.json")

# Кодировка игры и автоматическое шифрование для AdvHD
GAME_ENCODING = "cp1251"
ENCRYPT_ROL2 = True

# Настройки переноса строк (в AdvHD перенос внутри текста делается тегом %N)
MAX_LINE_LEN = 46
MAX_LINES_PER_BOX = 4
AUTO_WRAP = True

CHAR_BLOCK = re.compile(rb"char\x00([^\x00]*)\x00")

def fix_quote_punctuation(text: str) -> str:
    """Выравнивает точку после закрывающей кавычки по правилам русской пунктуации."""
    text = text.replace("…", "...")
    suffix = ""
    if text.endswith("%K%P"):
        suffix = "%K%P"
        body = text[:-4].rstrip()
    else:
        body = text.rstrip()

    # Если внутри кавычек уже есть знак завершения (..., !, ?, .), ?), !)), убираем лишнюю точку снаружи
    if body.endswith(("...».", '...".', "!».", '!".', "?».", '?".', ".)».", '.)".', "?)».", '?)".', "!)».", '!)".')):
        body = body[:-1]
    elif body.endswith(("...»", '..."', "!»", '!"', "?»", '?"', ".)»", '.)"', "?)»", '?)".', "!)»", '!)".')):
        pass
    elif body.endswith((".»", '."')) and not body.endswith(("..»", '.."')):
        body = body[:-2] + body[-1] + "."
    elif body.endswith(("»", '"')) and len(body) >= 2 and body[-2] not in ".!?…)":
        body = body + "."

    return body + suffix



def wrap_dialogue(text: str, max_len: int, block_idx: int = 0) -> str:
    """Разбивает длинную реплику по словам с помощью тега %N и предупреждает, если строк больше 4."""
    suffix = ""
    if text.endswith("%K%P"):
        suffix = "%K%P"
        body = text[:-4]
    else:
        body = text

    clean_body = " ".join(body.replace("\\n", " ").replace("\n", " ").replace("%N", " ").split())
    if not clean_body:
        return text

    lines = textwrap.wrap(clean_body, width=max_len, break_long_words=False)
    if len(lines) > MAX_LINES_PER_BOX:
        print(f"  [!] Переполнение (строк: {len(lines)} > {MAX_LINES_PER_BOX}) в блоке #{block_idx}: {clean_body[:45]}...")

    return "%N".join(lines) + suffix


def is_protected_range(pos: int, protected: list[tuple[int, int]]) -> bool:
    for start, end in protected:
        if start <= pos < end:
            return True
    return False


def find_safe_pointers(data: bytes, protected: list[tuple[int, int]]) -> list[int]:
    """Находит реальные 4-байтовые указатели переходов в байт-коде AdvHD."""
    size = len(data)
    pointers = set()
    valid_targets = {start for start, _ in protected}

    def is_valid_target(target: int) -> bool:
        if not (32 <= target < size) or is_protected_range(target, protected):
            return False
        if data[target:target + 5] == b"char\x00":
            return True
        # Цель прыжка в AdvHD всегда указывает на начало команды (байт < 0x40, >= 0xF0 или 0x64 смена фона)
        return (data[target] < 0x40) or (data[target] >= 0xF0) or (data[target] == 0x64)

    for pos in range(16, size - 4):
        if is_protected_range(pos, protected) or is_protected_range(pos + 3, protected):
            continue

        val = struct.unpack_from("<I", data, pos)[0]
        if not (32 <= val < size) or val == pos + 4:
            continue
        if is_protected_range(val, protected):
            continue

        # 1. Прыжок на известный текстовый блок или заголовок реплики
        if (val in valid_targets) or ((val - 5) in valid_targets) or ((val - 16) in valid_targets):
            pointers.add(pos)
            continue

        # 2 А. Стандартные переходы 0x07 <addr> и 0x06 <cond> <addr>
        if data[pos - 1] == 0x07 and data[pos - 2] in (0x00, 0xFF, 0x01, 0x02) and is_valid_target(val):
            pointers.add(pos)
            continue
        if pos >= 3 and data[pos - 2] == 0x06 and data[pos - 3] in (0x00, 0xFF, 0x01, 0x02) and is_valid_target(val):
            pointers.add(pos)
            continue
        # 2 Б. Локальные прыжки внутри опкода выбора 0x0F: <id:1B> 0x00 0x06 <addr:4B>
        if pos >= 3 and data[pos - 1] == 0x06 and data[pos - 2] == 0x00 and is_valid_target(val):
            pointers.add(pos)
            continue

        # 3. Условный переход по переменной/флагу (01 02 и 01 82):
        # Вариант А (1 адрес перехода): 01 <02|82> <var:4B> <val:4B> <pad:2B> <addr:4B> (12 байт до addr)
        if pos >= 12 and data[pos - 12] == 0x01 and data[pos - 11] in (0x02, 0x82):
            if is_valid_target(val) and val > pos:
                pointers.add(pos)
                continue

        # Вариант Б (2 адреса перехода для 01 02): 01 02 <var:2B> <float:4B> <addr1:4B> <addr2:4B> (8 байт до addr1)
        if pos + 8 <= size and pos >= 8 and data[pos - 8:pos - 6] == b"\x01\x02":
            val2 = struct.unpack_from("<I", data, pos + 4)[0]
            if is_valid_target(val) and is_valid_target(val2) and val > pos and val2 >= val:
                pointers.add(pos)
                pointers.add(pos + 4)
                continue

        # 4. Безусловный переход после ветки: 02 02 <addr:4B>
        if data[pos - 2:pos] == b"\x02\x02" and is_valid_target(val) and val > pos:
            pointers.add(pos)
            continue


    return sorted(pointers)


def encode_game_text(text: str, context: str = "") -> bytes:
    """Кодирует строку в cp1251 с нормализацией типографики и строгой проверкой нечитаемых символов."""
    normalized = (
        text.replace("—", "-")
            .replace("–", "-")
            .replace("«", '"')
            .replace("»", '"')
            .replace("“", '"')
            .replace("”", '"')
            .replace("‘", "'")
            .replace("’", "'")
            .replace("…", "...")
            .replace("\u00a0", " ")
            .replace("\u2009", " ")
            .replace("\u202f", " ")
    )
    try:
        return normalized.encode(GAME_ENCODING, errors="strict")
    except UnicodeEncodeError as exc:
        bad_char = normalized[exc.start:exc.end]
        print(f"  [!] Символ вне {GAME_ENCODING} ({context}): {bad_char!r} (U+{ord(bad_char[0]):04X}) -> заменён на '?'")
        return normalized.encode(GAME_ENCODING, errors="replace")


def verify_built_ws2(raw_plain: bytes, built_plain: bytes, expected_blocks: int, ws2_name: str) -> bool:
    """Самопроверка целостности собранного .ws2 до шифрования."""
    actual_blocks = len(CHAR_BLOCK.findall(built_plain))
    if actual_blocks != expected_blocks:
        print(f"[Ошибка проверки] {ws2_name}: число блоков char\\0 не совпадает ({actual_blocks} != {expected_blocks})")
        return False

    if len(built_plain) < 16 or built_plain[:8] != raw_plain[:8]:
        print(f"[Ошибка проверки] {ws2_name}: повреждён заголовок файла")
        return False

    return True


def build_file(json_path: Path, speaker_dict: dict[str, str], untranslated_speakers: set[str]):
    meta = json.loads(json_path.read_text(encoding="utf-8"))
    ws2_name = meta["source_file"]
    orig_path = ORIG_DIR / ws2_name

    if not orig_path.is_file():
        print(f"[Ошибка] Не найден оригинал: {orig_path}")
        return

    raw = orig_path.read_bytes()
    blocks = meta["blocks"]
    choices = meta.get("choices", [])

    replacements = []
    protected_ranges = []
    handled_lc = set()
    translated_count = 0


    for b in blocks:
        b_idx = b["index"]
        p_start = b["payload_offset"]
        p_end = p_start + b["payload_length"]
        protected_ranges.append((b["char_offset"], p_end + 1))

        # 1. Имя говорящего (%LC <имя>\0)
        lc_off = b.get("lc_offset")
        speaker = b.get("speaker")
        if lc_off is not None and speaker:
            handled_lc.add(lc_off)
            name_start = lc_off + 3
            name_end = raw.find(b"\x00", name_start)
            if name_end > name_start:
                protected_ranges.append((lc_off, name_end + 1))
                ru_speaker = (speaker_dict.get(speaker) or "").strip()
                if ru_speaker:
                    replacements.append((name_start, name_end, encode_game_text(ru_speaker, f"{ws2_name} имя {speaker}")))
                else:
                    untranslated_speakers.add(speaker)

        # 2. Реплика (после char\0 до \0)
        trans = (b.get("translation") or "").strip()
        if trans:
            orig_text = b["original"]
            if orig_text.endswith("%K%P") and not trans.endswith("%K%P"):
                trans += "%K%P"

            trans = fix_quote_punctuation(trans)

            if AUTO_WRAP:
                trans = wrap_dialogue(trans, MAX_LINE_LEN, b_idx)
            else:
                trans = trans.replace("\\n", " ").replace("\n", " ")

            replacements.append((p_start, p_end, encode_game_text(trans, f"{ws2_name} блок #{b_idx}")))
            translated_count += 1

    # Добор всех оставшихся тегов %LC <имя>\0 (если в JSON у блока стоял speaker: null)
    lc_pos = 0
    while True:
        lc_pos = raw.find(b"%LC", lc_pos)
        if lc_pos == -1:
            break
        if lc_pos not in handled_lc:
            name_start = lc_pos + 3
            name_end = raw.find(b"\x00", name_start)
            if name_end > name_start and (name_end - name_start) <= 64:
                raw_name = raw[name_start:name_end]
                if all(b >= 0x20 for b in raw_name):
                    sp_name = raw_name.decode("utf-8", errors="ignore").strip()
                    if sp_name and "%" not in sp_name:
                        protected_ranges.append((lc_pos, name_end + 1))
                        ru_speaker = (speaker_dict.get(sp_name) or "").strip()
                        if ru_speaker:
                            replacements.append((name_start, name_end, encode_game_text(ru_speaker, f"{ws2_name} имя {sp_name}")))
                        else:
                            untranslated_speakers.add(sp_name)
        lc_pos += 3

    
    # 3. Варианты выбора (опкод 0x0F)
    for ch in choices:
        c_idx = ch.get("index", 0)
        c_start = ch["payload_offset"]
        c_end = c_start + ch["payload_length"]
        protected_ranges.append((c_start, c_end + 1))

        c_trans = (ch.get("translation") or "").strip()
        if c_trans:
            c_clean = " ".join(c_trans.replace("\\n", " ").replace("\n", " ").replace("%N", " ").split())
            replacements.append((c_start, c_end, encode_game_text(c_clean, f"{ws2_name} выбор #{c_idx}")))
            translated_count += 1

    if translated_count == 0:
        print(f"[Пропуск] {json_path.name}: нет переведённых строк")
        return

    replacements.sort(key=lambda r: r[0])

    # Проверка отсутствия наложения диапазонов замен
    for i in range(1, len(replacements)):
        if replacements[i][0] < replacements[i - 1][1]:
            print(f"[Ошибка] {ws2_name}: пересечение смещений при сборке!")
            return

    ptr_locs = find_safe_pointers(raw, protected_ranges)

    def remap_offset(old_off: int) -> int:
        delta = 0
        for r_start, r_end, r_bytes in replacements:
            if old_off > r_start:
                delta += len(r_bytes) - (r_end - r_start)
            else:
                break
        return old_off + delta

    file_size_delta = sum(len(r_bytes) - (r_end - r_start) for r_start, r_end, r_bytes in replacements)
    expected_final_size = len(raw) + file_size_delta

    patched_raw = bytearray(raw)
    for p_pos in ptr_locs:
        old_target = struct.unpack_from("<I", raw, p_pos)[0]
        new_target = remap_offset(old_target)
        if not (0 <= new_target < expected_final_size):
            print(f"[Ошибка проверки] {ws2_name}: указатель на 0x{p_pos:X} вышел за пределы файла ({new_target})")
            return
        struct.pack_into("<I", patched_raw, p_pos, new_target)

    out_buf = bytearray()
    cursor = 0
    for r_start, r_end, r_bytes in replacements:
        out_buf.extend(patched_raw[cursor:r_start])
        out_buf.extend(r_bytes)
        cursor = r_end
    out_buf.extend(patched_raw[cursor:])


    if not verify_built_ws2(raw, bytes(out_buf), len(blocks), ws2_name):
        return

    # Шифруем готовый .ws2 циклическим сдвигом влево на 2 бита (ROL 2)
    if ENCRYPT_ROL2:
        final_bytes = bytes(((b << 2) & 0xFF) | (b >> 6) for b in out_buf)
    else:
        final_bytes = bytes(out_buf)

    out_path = READY_DIR / ws2_name
    if out_path.is_file() and out_path.read_bytes() == final_bytes:
        print(f"[Без изменений] {ws2_name} актуален")
        return

    out_path.write_bytes(final_bytes)
    total_items = len(blocks) + len(choices)
    print(f"Собран: {ws2_name} (строк: {translated_count}/{total_items}, размер: {len(final_bytes)} байт)")


def main():
    READY_DIR.mkdir(exist_ok=True)
    speaker_dict = json.loads(SPEAKERS_FILE.read_text(encoding="utf-8")) if SPEAKERS_FILE.is_file() else {}
    untranslated_speakers: set[str] = set()

    json_files = sorted(JSON_DIR.glob("*.json"))
    if not json_files:
        print(f"В папке {JSON_DIR} нет JSON-файлов")
        return

    for jf in json_files:
        build_file(jf, speaker_dict, untranslated_speakers)

    if untranslated_speakers:
        print("\n[Внимание] Встречены имена без перевода в speakers.json:")
        for sp in sorted(untranslated_speakers):
            print(f"  - {sp}")

    # Автогенерация манифеста с относительными путями
    packer_dir = READY_DIR.resolve().parent / "ARC_Packer_Universal_batch"
    packer_dir.mkdir(parents=True, exist_ok=True)
    ready_files = sorted(READY_DIR.glob("*.ws2"))
    lines = [f"{f.name}|..\\3_ws2_ready\\{f.name}" for f in ready_files]
    manifest_path = packer_dir / "replacements.txt"
    manifest_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[Манифест] Обновлён {manifest_path}: файлов — {len(ready_files)}")

    print("\nСборка завершена! Готовые файлы в 3_ws2_ready можно сразу класть в папку Rio\\ игры.")


if __name__ == "__main__":
    main()
