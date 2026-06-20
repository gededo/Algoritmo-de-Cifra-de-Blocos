# =====================================================
# Cifra de Bloco Simétrica de 32 bits
# Trabalho Acadêmico
# =====================================================

import os

BLOCK_SIZE = 4  # 4 bytes = 32 bits
ROUNDS = 4


# =====================================================
# Função para rotação circular à esquerda
# =====================================================
def rotl(value, shift):
    return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF


# =====================================================
# Gera chave principal de 32 bits a partir da string
# =====================================================
def generate_master_key(password):
    key = 0

    for c in password:
        key = ((key * 31) + ord(c)) & 0xFFFFFFFF

    return key


# =====================================================
# Gera subchaves para cada rodada
# =====================================================
def generate_round_keys(master_key):

    keys = []

    for i in range(ROUNDS):

        k = rotl(master_key, (i + 1) * 5)

        k ^= (0x9E3779B9 * (i + 1)) & 0xFFFFFFFF

        keys.append(k)

    return keys


# =====================================================
# Substituição dependente da chave
# =====================================================
def substitute(block, key):

    result = 0

    for i in range(4):

        byte = (block >> (i * 8)) & 0xFF

        shift = (key >> (i * 8)) & 0xFF

        byte = (byte + shift) % 256

        result |= byte << (i * 8)

    return result


# =====================================================
# Substituição inversa
# =====================================================
def inverse_substitute(block, key):

    result = 0

    for i in range(4):

        byte = (block >> (i * 8)) & 0xFF

        shift = (key >> (i * 8)) & 0xFF

        byte = (byte - shift) % 256

        result |= byte << (i * 8)

    return result


# =====================================================
# Permutação dependente da chave
# Rotação baseada nos últimos 5 bits da chave
# =====================================================
def permute(block, key):

    shift = key & 31

    return rotl(block, shift)


# =====================================================
# Permutação inversa
# =====================================================
def inverse_permute(block, key):

    shift = key & 31

    return rotl(block, 32 - shift)


# =====================================================
# Criptografa um bloco de 32 bits
# =====================================================
def encrypt_block(block, round_keys):

    for key in round_keys:

        # Mistura com subchave
        block ^= key

        # Substituição
        block = substitute(block, key)

        # Permutação
        block = permute(block, key)

    return block


# =====================================================
# Descriptografa um bloco de 32 bits
# =====================================================
def decrypt_block(block, round_keys):

    for key in reversed(round_keys):

        block = inverse_permute(block, key)

        block = inverse_substitute(block, key)

        block ^= key

    return block


# =====================================================
# Criptografa arquivo
# =====================================================
def encrypt_file(input_files: list, password):

    master_key = generate_master_key(password)
    round_keys = generate_round_keys(master_key)

    for input_file in input_files:

        output_file = input_file.split(".")[0] + ".encrypt"

        with open(os.path.join("input", input_file), "rb") as f:
            data = f.read()

        padding = BLOCK_SIZE - (len(data) % BLOCK_SIZE)

        if padding != BLOCK_SIZE:
            data += bytes([padding]) * padding

        encrypted = bytearray()

        for i in range(0, len(data), BLOCK_SIZE):

            block = int.from_bytes(data[i : i + 4], "big")

            cipher = encrypt_block(block, round_keys)

            encrypted.extend(cipher.to_bytes(4, "big"))

        with open(os.path.join("output", output_file), "wb") as f:
            f.write(encrypted)


# =====================================================
# Descriptografa arquivo
# =====================================================
def decrypt_file(input_files, password):

    master_key = generate_master_key(password)
    round_keys = generate_round_keys(master_key)

    for input_file in input_files:

        output_file = input_file.split(".")[0] + ".decrypt"

        with open(os.path.join("input", input_file), "rb") as f:
            data = f.read()

        decrypted = bytearray()

        for i in range(0, len(data), BLOCK_SIZE):

            block = int.from_bytes(data[i : i + 4], "big")

            plain = decrypt_block(block, round_keys)

            decrypted.extend(plain.to_bytes(4, "big"))

        if len(decrypted) > 0:
            pad = decrypted[-1]

            if 1 <= pad <= 4:
                decrypted = decrypted[:-pad]

        with open(os.path.join("output", output_file), "wb") as f:  # type: ignore
            f.write(decrypted)
