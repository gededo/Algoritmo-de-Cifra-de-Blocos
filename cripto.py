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

    k = master_key

    for i in range(ROUNDS):
        k ^= (k << 13) & 0xFFFFFFFF
        k ^= (k >> 17)
        k ^= (k << 5)
        k = (k + 0x9E3779B9 + i) & 0xFFFFFFFF

        keys.append(k)

    return keys


# =====================================================
# Substituição dependente da chave
# =====================================================
def substitute(block, key):
    result = 0

    for i in range(4):
        byte = (block >> (i * 8)) & 0xFF

        k = (key >> (i * 8)) & 0xFF #dependência da chave

        byte ^= k
        byte = (byte * 7 + k * 3 + 0xA5) & 0xFF
        byte ^= (k >> (i % 3))

        result |= byte << (i * 8)

    return result


# =====================================================
# Substituição inversa
# =====================================================
def inverse_substitute(block, key):
    result = 0
    inv7 = 183

    for i in range(4):
        cifra = (block >> (i * 8)) & 0xFF
        k = (key >> (i * 8)) & 0xFF # dependência da chave

        # 1. desfaz XOR final
        byte = cifra ^ (k >> (i % 3))

        # 2. desfaz multiplicação + constante
        byte = (byte - 0xA5 - (k * 3)) & 0xFF
        byte = (byte * inv7) & 0xFF

        # 3. desfaz XOR inicial
        byte ^= k

        result |= byte << (i * 8)

    return result


# =====================================================
# Permutação dependente da chave
# =====================================================
def permute(block, key):
    shift = key & 0x7  # 0–7 bits de variação

    #troca de bytes
    b0 = (block >> 24) & 0xFF
    b1 = (block >> 16) & 0xFF
    b2 = (block >> 8) & 0xFF
    b3 = block & 0xFF

    if shift % 2 == 0: #dependente da chave
        return (b1 << 24) | (b3 << 16) | (b0 << 8) | b2
    else:
        return ((b2 << 24) | (b0 << 16) | (b3 << 8) | b1)


# =====================================================
# Permutação inversa
# =====================================================
def inverse_permute(block, key):
    shift = key & 0x7

    b0 = (block >> 24) & 0xFF
    b1 = (block >> 16) & 0xFF
    b2 = (block >> 8) & 0xFF
    b3 = block & 0xFF

    if shift % 2 == 0:
        # inverso de (b1, b3, b0, b2)
        return (b2 << 24) | (b0 << 16) | (b3 << 8) | b1
    else:
        # inverso de (b2, b0, b3, b1)
        return (b1 << 24) | (b3 << 16) | (b0 << 8) | b2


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
