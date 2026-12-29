import secrets   # Модуль для криптостойкой генерации случайных чисел / Cryptographically secure random number generation
import hashlib   # Модуль для хэширования и генерации ключей (KDF) / Hashing and Key Derivation Functions (KDF)
import math      # Математические функции (нужны для расчёта энтропии) / Math functions (needed for entropy calculation)
import argparse  # Парсер аргументов командной строки (CLI) / Command-Line Interface (CLI) argument parser


# ==============================================================================
# BLOCK 1: ГЕНЕРАЦИЯ КЛЮЧА И СОЛИ / KEY DERIVATION AND SALT GENERATION
# ==============================================================================
def derive_key(password: str, salt: bytes = None) -> tuple[bytes, bytes]:
    """
    RU: Превращает текстовый пароль и случайную «соль» в длинный криптостойкий
        ключевой поток (512 байт) с помощью алгоритма PBKDF2-HMAC-SHA256.
    EN: Derives a 512-byte cryptographically strong key stream from a text
        password and a random salt using PBKDF2-HMAC-SHA256.
    """
    # RU: Если соль не передана (режим шифрования), генерируем 16 случайных байт.
    # EN: If no salt is provided (encryption mode), generate 16 random bytes.
    if salt is None:
        salt = secrets.token_bytes(16)

    # RU: Переводим строку пароля в последовательность байтов UTF-8.
    # EN: Encode the password string into UTF-8 bytes.
    password_bytes = password.encode('utf-8')

    # RU: Растягиваем ключ на 200 000 итераций (защита от перебора паролей) и получаем 512 байт.
    # EN: Stretch the key over 200,000 iterations (brute-force protection) to produce 512 bytes.
    key_stream = hashlib.pbkdf2_hmac('sha256', password_bytes, salt, 200000, dklen=512)

    # RU: Возвращаем готовый ключевой поток и использованную соль.
    # EN: Return the derived key stream and the salt used.
    return key_stream, salt


# ==============================================================================
# BLOCK 2: ТАБЛИЦЫ НЕЛИНЕЙНОЙ ЗАМЕНЫ / NON-LINEAR SUBSTITUTION BOXES (S-BOX)
# ==============================================================================
def generate_sboxes(key_stream: bytes) -> tuple[list[int], list[int]]:
    """
    RU: Строит прямую (sbox) и обратную (inv_sbox) таблицы подстановки из 256 байт
        на основе ключевого потока (алгоритм перемешивания Фишера — Йетса).
    EN: Generates forward (sbox) and inverse (inv_sbox) 256-byte substitution tables
        deterministically from the key stream using the Fisher-Yates shuffle.
    """
    # RU: Создаём упорядоченный список всех возможных значений байта (0..255).
    # EN: Create an ordered list of all possible byte values (0..255).
    sbox = list(range(256))

    # RU: Детерминированно перемешиваем таблицу с помощью байтов из key_stream.
    # EN: Deterministically shuffle the table using bytes from key_stream.
    for i in range(255, 0, -1):
        j = key_stream[i % len(key_stream)] % (i + 1)
        sbox[i], sbox[j] = sbox[j], sbox[i]

    # RU: Строим обратную таблицу для расшифровки (меняем индекс и значение местами).
    # EN: Build the inverse table for decryption (swap indices and values).
    inv_sbox = [0] * 256
    for idx, val in enumerate(sbox):
        inv_sbox[val] = idx

    return sbox, inv_sbox


# ==============================================================================
# BLOCK 3: ПОБИТОВОЕ ЦИКЛИЧЕСКОЕ ВРАЩЕНИЕ / BITWISE CIRCULAR ROTATION (8-BIT)
# ==============================================================================
def rotl8(byte_val: int, shift: int) -> int:
    """
    RU: Циклический сдвиг 8-битного числа влево (выдвинутые слева биты возвращаются справа).
    EN: Circular bitwise left shift on an 8-bit integer (bits shifted out on the left wrap to the right).
    """
    shift %= 8
    return ((byte_val << shift) & 0xFF | (byte_val >> (8 - shift))) & 0xFF


def rotr8(byte_val: int, shift: int) -> int:
    """
    RU: Циклический сдвиг 8-битного числа вправо (обратная операция к rotl8).
    EN: Circular bitwise right shift on an 8-bit integer (inverse operation of rotl8).
    """
    shift %= 8
    return ((byte_val >> shift) & 0xFF | (byte_val << (8 - shift))) & 0xFF


# ==============================================================================
# BLOCK 4: 16-РАУНДОВЫЙ КОНВЕЙЕР ШИФРОВАНИЯ И РАСШИФРОВКИ / 16-ROUND SP-NETWORK
# ==============================================================================
def encrypt_data(plaintext: bytes, password: str, rounds: int = 16) -> bytes:
    """
    RU: Шифрует байты за N раундов: XOR с ключом -> замена S-Box -> вращение rotl8 ->
        лавинное сцепление соседних байтов -> разворот массива.
    EN: Encrypts bytes over N rounds: Key XOR -> S-Box substitution -> rotl8 rotation ->
        avalanche byte chaining -> array reversal.
    """
    key_stream, salt = derive_key(password)
    sbox, _ = generate_sboxes(key_stream)

    # RU: Используем изменяемый массив байтов для быстрой обработки в памяти.
    # EN: Use a mutable bytearray for in-place memory manipulation.
    buf = bytearray(plaintext)

    for r in range(rounds):
        # RU: Вычисляем уникальное смещение в ключевом потоке для текущего раунда.
        # EN: Calculate a unique key stream offset for the current round.
        offset = (r * 31) % len(key_stream)

        # RU: Слой подстановки и перемешивания (Confusion).
        # EN: Substitution and bit-mixing layer (Confusion).
        for i in range(len(buf)):
            k = key_stream[(offset + i) % len(key_stream)]
            val = buf[i] ^ k
            val = sbox[val]
            val = rotl8(val, (k + r) % 8)
            buf[i] = val

        # RU: Слой распространения и разворот для лавинного эффекта (Diffusion).
        # EN: Propagation layer and reversal for the avalanche effect (Diffusion).
        for i in range(1, len(buf)):
            buf[i] ^= buf[i - 1]
        buf.reverse()

    # RU: Приклеиваем 16 байт открытой соли в начало шифротекста.
    # EN: Prepend the 16-byte salt to the resulting ciphertext.
    return salt + bytes(buf)


def decrypt_data(ciphertext: bytes, password: str, rounds: int = 16) -> bytes:
    """
    RU: Выполняет все шаги шифрования в строго обратном порядке.
        Не проверяет верность пароля (при неверном ключе выдаёт случайный шум).
    EN: Reverses all encryption steps in exact mirror order.
        Does not validate the password (outputs random noise on wrong key).
    """
    # RU: Извлекаем первые 16 байт соли и отделяем тело шифротекста.
    # EN: Extract the first 16 bytes of salt and separate the ciphertext body.
    salt = ciphertext[:16]
    buf = bytearray(ciphertext[16:])

    key_stream, _ = derive_key(password, salt)
    _, inv_sbox = generate_sboxes(key_stream)

    # RU: Проходим по раундам от последнего к первому.
    # EN: Iterate through rounds from last to first.
    for r in range(rounds - 1, -1, -1):
        # RU: Отменяем разворот массива и снимаем сцепление с конца к началу.
        # EN: Undo array reversal and remove byte chaining from end to start.
        buf.reverse()
        for i in range(len(buf) - 1, 0, -1):
            buf[i] ^= buf[i - 1]

        # RU: Отменяем вращение, обратную замену S-Box и XOR с раундовым ключом.
        # EN: Undo bit rotation, inverse S-Box substitution, and round key XOR.
        offset = (r * 31) % len(key_stream)
        for i in range(len(buf)):
            k = key_stream[(offset + i) % len(key_stream)]
            val = rotr8(buf[i], (k + r) % 8)
            val = inv_sbox[val]
            buf[i] = val ^ k

    return bytes(buf)


# ==============================================================================
# BLOCK 5: КРИПТОАНАЛИТИКА И ДЕМО-РЕЖИМ (CLI) / ENTROPY ANALYSIS & CLI DEMO
# ==============================================================================
def shannon_entropy(data: bytes) -> float:
    """
    RU: Вычисляет информационную энтропию Шеннона (от 0.0 до 8.0 бит/байт)
        для оценки степени случайности шифротекста.
    EN: Calculates Shannon information entropy (0.0 to 8.0 bits/byte)
        to measure the randomness of the ciphertext.
    """
    if not data:
        return 0.0
    total = len(data)
    entropy = sum(
        -(data.count(b) / total) * math.log2(data.count(b) / total)
        for b in set(data)
    )
    return round(entropy, 4)


def run_demo(text: str, password: str) -> None:
    """
    RU: Запускает демонстрацию шифрования, замера энтропии и попытки взлома.
    EN: Runs an in-memory demonstration of encryption, entropy measurement, and wrong-key attack.
    """
    raw = text.encode("utf-8")
    enc = encrypt_data(raw, password)

    print(f"1. Исходный / Plaintext:      {text} | Энтропия / Entropy: {shannon_entropy(raw)}")
    print(f"2. Шифротекст / Ciphertext:   {enc[16:].hex()} | Энтропия / Entropy: {shannon_entropy(enc[16:])}")
    print(f"3. Взлом / Wrong Key Attack:  {decrypt_data(enc, 'hacker_123').decode('utf-8', errors='replace')}")
    print(f"4. Расшифровка / Decrypted:   {decrypt_data(enc, password).decode('utf-8')}")


if __name__ == "__main__":
    # RU: Настройка параметров командной строки (--demo и --text).
    # EN: Configure command-line interface flags (--demo and --text).
    parser = argparse.ArgumentParser(description="16-round Custom SP-Network Cipher")
    parser.add_argument("--demo", action="store_true", help="Run encryption & entropy demo")
    parser.add_argument("--text", default="Секретные данные DevSecOps 2026", help="Custom text to encrypt")
    args = parser.parse_args()

    if args.demo:
        run_demo(args.text, "DevSecOps_key_2026")
    else:
        parser.print_help()
