# =====================================================
# Cifra de Bloco Simétrica de 32 bits (Efeito Avalanche + CBC)
# Trabalho Acadêmico
# =====================================================

import os

BLOCK_SIZE = 4  # 4 bytes = 32 bits
ROUNDS = 16  # 16 rodadas para garantir espalhamento (avalanche)


# =====================================================
# Funções para rotação de bits
# =====================================================
def rotl(value, shift):
    """Rotação circular à esquerda de 32 bits"""
    return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF


def rotr(value, shift):
    """Rotação circular à direita de 32 bits (Usado na descriptografia)"""
    return ((value >> shift) | (value << (32 - shift))) & 0xFFFFFFFF


# =====================================================
# Gera chave principal de 32 bits a partir da string
# =====================================================
def generate_master_key(password):
    key = 0x811C9DC5  # Semente inicial para evitar chaves fracas

    for c in password:
        key ^= ord(c)
        # Mistura forte para gerar avalanche logo na criação da chave
        key = ((key * 16777619) + 0x9E3779B9) & 0xFFFFFFFF
        key = rotl(key, 13)

    return key


# =====================================================
# Gera subchaves para cada rodada
# =====================================================
def generate_round_keys(master_key):
    keys = []
    k = master_key

    for i in range(ROUNDS):
        k ^= (k << 13) & 0xFFFFFFFF
        k ^= k >> 17
        k ^= (k << 5) & 0xFFFFFFFF
        k = (k + 0x9E3779B9 + i) & 0xFFFFFFFF
        keys.append(k)

    return keys


# =====================================================
# Substituição dependente da chave (Confusão)
# =====================================================
def substitute(block, key):
    result = 0

    for i in range(4):
        byte = (block >> (i * 8)) & 0xFF
        k = (key >> (i * 8)) & 0xFF

        byte ^= k
        byte = (byte * 7 + k * 3 + 0xA5) & 0xFF
        byte ^= k >> (i % 3)

        result |= byte << (i * 8)

    return result


# =====================================================
# Substituição inversa
# =====================================================
def inverse_substitute(block, key):
    result = 0
    inv7 = 183  # Inverso modular de 7 mod 256

    for i in range(4):
        cifra = (block >> (i * 8)) & 0xFF
        k = (key >> (i * 8)) & 0xFF

        byte = cifra ^ (k >> (i % 3))
        byte = (byte - 0xA5 - (k * 3)) & 0xFF
        byte = (byte * inv7) & 0xFF
        byte ^= k

        result |= byte << (i * 8)

    return result


# =====================================================
# Permutação dependente da chave (Difusão Forte)
# =====================================================
def permute(block, key):
    # Extração dos bytes
    b0 = (block >> 24) & 0xFF
    b1 = (block >> 16) & 0xFF
    b2 = (block >> 8) & 0xFF
    b3 = block & 0xFF

    # Cascata de Somas: Força os bits a interagirem com os bytes vizinhos
    b0 = (b0 + b1) & 0xFF
    b1 = (b1 + b2) & 0xFF
    b2 = (b2 + b3) & 0xFF
    b3 = (b3 + b0) & 0xFF

    mixed = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3

    # Rotação global de bits: Rompe a fronteira dos bytes
    shift = (key ^ (key >> 16)) & 0x1F
    return rotl(mixed, shift)


# =====================================================
# Permutação inversa
# =====================================================
def inverse_permute(block, key):
    shift = (key ^ (key >> 16)) & 0x1F

    # Desfaz a rotação global
    block = rotr(block, shift)

    b0 = (block >> 24) & 0xFF
    b1 = (block >> 16) & 0xFF
    b2 = (block >> 8) & 0xFF
    b3 = block & 0xFF

    # Desfaz a cascata de somas na ordem EXATAMENTE reversa
    b3 = (b3 - b0) & 0xFF
    b2 = (b2 - b3) & 0xFF
    b1 = (b1 - b2) & 0xFF
    b0 = (b0 - b1) & 0xFF

    return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3


# =====================================================
# Criptografa um bloco de 32 bits (A Função Principal)
# =====================================================
def encrypt_block(block, round_keys):
    # O enumerate(round_keys, start=1) ajuda a contar as rodadas de 1 a 16
    for i, key in enumerate(round_keys, start=1):
        block ^= key  # Adição da Chave
        block = substitute(block, key)  # Confusão
        block = permute(block, key)  # Difusão

        # DEBUG >>> RESULTADO PARCIAL <<<
        # print(f"Rodada {i:02d}: {hex(block)}")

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
# Criptografa arquivo (Modo CBC)
# =====================================================
def encrypt_file(input_files: list, password):
    master_key = generate_master_key(password)
    round_keys = generate_round_keys(master_key)

    # Vetor de Inicialização (IV)
    iv_base = (master_key ^ 0xDEADBEEF) & 0xFFFFFFFF

    for input_file in input_files:
        output_file = input_file.split(".")[0] + ".encrypt"

        with open(os.path.join("input", input_file), "rb") as f:
            data = f.read()

        # Padding PKCS#7
        padding = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
        data += bytes([padding]) * padding

        encrypted = bytearray()

        # O bloco anterior começa sendo o IV
        previous_cipher_block = iv_base

        for i in range(0, len(data), BLOCK_SIZE):
            plain_block = int.from_bytes(data[i : i + 4], "big")

            # CBC: XOR do texto plano com o bloco cifrado anterior ANTES de encriptar
            mixed_block = plain_block ^ previous_cipher_block

            cipher_block = encrypt_block(mixed_block, round_keys)

            encrypted.extend(cipher_block.to_bytes(4, "big"))

            # Atualiza o bloco anterior para a próxima iteração
            previous_cipher_block = cipher_block

        with open(os.path.join("output", output_file), "wb") as f:
            f.write(encrypted)


# =====================================================
# Descriptografa arquivo (Modo CBC)
# =====================================================
def decrypt_file(input_files, password):
    master_key = generate_master_key(password)
    round_keys = generate_round_keys(master_key)

    iv_base = (master_key ^ 0xDEADBEEF) & 0xFFFFFFFF

    for input_file in input_files:
        output_file = input_file.split(".")[0] + ".decrypt"

        with open(os.path.join("input", input_file), "rb") as f:
            data = f.read()

        decrypted = bytearray()

        previous_cipher_block = iv_base

        for i in range(0, len(data), BLOCK_SIZE):
            cipher_block = int.from_bytes(data[i : i + 4], "big")

            # Descriptografa o bloco
            decrypted_mixed = decrypt_block(cipher_block, round_keys)

            # CBC: XOR com o bloco cifrado anterior DEPOIS de decriptar
            plain_block = decrypted_mixed ^ previous_cipher_block

            decrypted.extend(plain_block.to_bytes(4, "big"))

            # Atualiza o bloco anterior
            previous_cipher_block = cipher_block

        # Remove o preenchimento PKCS#7
        if len(decrypted) > 0:
            pad = decrypted[-1]
            if 1 <= pad <= 4:
                decrypted = decrypted[:-pad]

        with open(os.path.join("output", output_file), "wb") as f:
            f.write(decrypted)
