from cripto import encrypt_file, decrypt_file
import os

# CLI
if __name__ == "__main__":

    while True:
        op = input("\n1 - Criptografar\n2 - Descriptografar\nEscolha: ")
        if op not in ("1", "2"):
            print("\nOpção inválida.")
        else:
            break

    key = input("Qual a chave: ")

    dirs = [d for d in os.listdir(".") if os.path.isdir(d)]

    if "input" not in dirs:
        print(
            '\nVocê precisa colocar os arquivos que serão criptografados na pasta "input" '
        )
        os.makedirs("input")
        exit()

    input_files = [
        f for f in os.listdir("input") if os.path.isfile(os.path.join("input", f))
    ]

    if not input_files:
        print(
            '\nVocê precisa colocar os arquivos que serão criptografados na pasta "input" '
        )
        exit()

    os.makedirs("output", exist_ok=True)

    if op == "1":
        encrypt_file(input_files, key)
        print("\nArquivo criptografado.")

    elif op == "2":
        decrypt_file(input_files, key)
        print("\nArquivo descriptografado.")

    else:
        print("\nOpção inválida.")
