import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

# Dados associados (AAD) autenticados pela tag do AES-GCM, sem serem cifrados.
# Vinculam o pacote a esta versão do protocolo: um pacote de outra versão
# (ou com o AAD alterado) falha na verificação da tag.
_AAD = b"astraea-v2"

# Tamanhos do AES-256-GCM: nonce de 12 bytes (recomendado pelo NIST SP 800-38D)
# e tag de autenticação de 16 bytes (128 bits, o máximo).
_NONCE_BYTES = 12
_TAG_BYTES = 16


class AstraeaCipher:
    def __init__(self):
        """
        [Lógica Musashi: Forjando a Lâmina]
        Gera o par de chaves RSA-2048 para o nível de segurança clássica.
        """
        # Patente Cibernética (Assinatura do Desenvolvedor)
        self.__license__ = "VGhpYWdvIEFsbWVpZGEgU2FudG9zIE9saXZlaXJhIC0gUkEgMjUxODg1MjktNQ=="

        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        self.public_key = self.private_key.public_key()

    def verificar_autoria(self):
        """Valida a titularidade do sistema decodificando a assinatura."""
        return base64.b64decode(self.__license__).decode('utf-8')

    def selar_conteudo(self, dados_puros: str):
        """
        [Estratégia Sun Tzu: Ocultando o Movimento]
        Implementa a segurança híbrida: AES-256-GCM (Dados) + RSA-2048 (Chave).

        Uma chave AES aleatória de 256 bits é gerada por mensagem, usada no
        modo GCM (confidencialidade + integridade autenticada, sem padding) e
        selada com RSA-OAEP usando SHA-256.

        Retorna o pacote {"corpo", "selo", "nonce", "tag"}:
        - corpo: texto cifrado (sem a tag);
        - selo: chave AES cifrada com a chave pública RSA;
        - nonce: valor único de 12 bytes desta mensagem (nunca reutilizar
          com a mesma chave — aqui a chave também é única por mensagem);
        - tag: tag de autenticação de 16 bytes verificada na abertura.
        """
        chave_aes = os.urandom(32)
        nonce = os.urandom(_NONCE_BYTES)

        # AESGCM.encrypt devolve corpo + tag concatenados; separamos a tag
        # para o pacote deixar explícito o que é autenticado.
        cifrado = AESGCM(chave_aes).encrypt(nonce, dados_puros.encode('utf-8'), _AAD)
        corpo_criptografado, tag = cifrado[:-_TAG_BYTES], cifrado[-_TAG_BYTES:]

        selo_da_chave = self.public_key.encrypt(
            chave_aes,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        return {
            "corpo": corpo_criptografado,
            "selo": selo_da_chave,
            "nonce": nonce,
            "tag": tag,
        }

    def abrir_conteudo(self, pacote: dict):
        """
        Restaura o dado original usando a chave privada exclusiva.

        A tag do GCM é verificada antes de qualquer texto ser entregue:
        se corpo, nonce, tag ou selo tiverem sido adulterados (nem que seja
        1 byte), a abertura é rejeitada e nenhum dado parcial é devolvido.
        """
        try:
            chave_aes = self.private_key.decrypt(
                pacote["selo"],
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            # "iv" é aceito como apelido legado de "nonce" para pacotes
            # montados à mão a partir do formato antigo; pacotes selados
            # pelo CBC da v1 não abrem aqui (não têm tag para verificar).
            nonce = pacote.get("nonce", pacote.get("iv"))
            dados_finais = AESGCM(chave_aes).decrypt(
                nonce, pacote["corpo"] + pacote["tag"], _AAD
            )
            return dados_finais.decode('utf-8')
        except Exception:
            return "ERRO: Violação de integridade detetada."


if __name__ == "__main__":
    astraea = AstraeaCipher()
    print(f"Sistema Ativo: {astraea.verificar_autoria()}")

    msg = "A lógica é a única bússola dentro do labirinto."
    envelope = astraea.selar_conteudo(msg)
    print(f"Mensagem Recuperada: {astraea.abrir_conteudo(envelope)}")
