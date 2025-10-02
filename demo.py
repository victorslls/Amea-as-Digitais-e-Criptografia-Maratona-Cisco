from crypto_utils import (
    generate_rsa_keypair,
    hybrid_encrypt,
    hybrid_decrypt,
    hash_password,
    verify_password
)

def main():
    print("---- Geração de chaves RSA (3072 bits) ----")
    priv_pem, pub_pem = generate_rsa_keypair()
    print("Chave pública (PEM):")
    print(pub_pem.decode('utf-8')[:200] + "...")  # imprime cabeçalho curto
    print("Chave privada gerada (armazenar com segurança).")

    # Mensagem para cifrar — simula dado sensível
    mensagem = "Paciente: João Silva; Diagnostico: ExameX positivo; Plano: A".encode("utf-8")

    print("\n---- Criptografia Híbrida: encrypt ----")
    payload = hybrid_encrypt(pub_pem, mensagem)
    print("Payload criptografado (JSON base64) tamanho:", len(payload))

    print("\n---- Decrypt ----")
    recovered = hybrid_decrypt(priv_pem, payload)
    print("Decriptação OK? ", recovered == mensagem)
    if recovered == mensagem:
        print("Mensagem recuperada:", recovered.decode('utf-8'))

    # Senha -> Argon2id
    senha = "SenhaForteDoUsuario123!"
    print("\n---- Hashing de senha com Argon2id ----")
    hashed = hash_password(senha)
    print("Hash (salvar no DB):", hashed)

    # Verificação correta/errada
    print("Verificação (senha correta):", verify_password(hashed, senha))
    print("Verificação (senha errada):", verify_password(hashed, "senha_errada"))

if __name__ == "__main__":
    main()
