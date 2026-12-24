"""Astraea Quantum-Guard Protocol.

Envelope híbrido: AES-256-GCM cifra o conteúdo com uma chave aleatória
única por mensagem; RSA-OAEP (SHA-256) sela essa chave para o dono do
par de chaves. A tag do GCM autentica corpo e nonce antes de qualquer
texto ser entregue.

Limite honesto: o AES-256 é resistente a computadores quânticos, mas o
RSA que protege a chave AES ainda não é pós-quântico. O encapsulamento
híbrido X25519 + ML-KEM-768 é o próximo passo planejado, ainda não
implementado neste módulo.
"""

import base64
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

__all__ = ["AstraeaCipher", "ERRO_INTEGRIDADE"]

# Dados associados (AAD) autenticados pela tag do AES-GCM, sem serem
# cifrados. Vinculam o pacote a esta versão do protocolo: um pacote de
# outra versão (ou com o AAD alterado) falha na verificação da tag.
_AAD = b"astraea-v2"

# Tamanhos do AES-256-GCM: chave de 32 bytes, nonce de 12 bytes
# (recomendado pelo NIST SP 800-38D) e tag de 16 bytes (128 bits).
_CHAVE_AES_BYTES = 32
_NONCE_BYTES = 12
_TAG_BYTES = 16

# Mensagem única devolvida quando a abertura falha. Não distinguimos o
# motivo (adulteração, chave errada ou pacote malformado) para não dar
# pista a quem estiver testando pacotes contra o sistema.
ERRO_INTEGRIDADE = "ERRO: Violação de integridade detetada."


def _oaep() -> padding.OAEP:
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


class AstraeaCipher:
    """Sela e abre conteúdo com AES-256-GCM + envelope RSA-OAEP."""

    def __init__(self, key_size: int = 2048):
        """
        [Lógica Musashi: Forjando a Lâmina]
        Gera o par de chaves RSA para o nível de segurança clássica.

        key_size: tamanho da chave RSA em bits (padrão 2048, mínimo
        aceito). Valores maiores, como 3072, selam/abrem mais devagar
        em troca de margem clássica maior. Pacotes selados com um
        tamanho só abrem com a chave privada correspondente.
        """
        if not isinstance(key_size, int) or isinstance(key_size, bool):
            raise TypeError("key_size deve ser um inteiro (bits).")
        if key_size < 2048:
            raise ValueError("key_size mínimo é 2048 bits.")

        # Patente Cibernética (Assinatura do Desenvolvedor)
        self.__license__ = "VGhpYWdvIEFsbWVpZGEgU2FudG9zIE9saXZlaXJhIC0gUkEgMjUxODg1MjktNQ=="

        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
        )
        self.public_key = self.private_key.public_key()

    def verificar_autoria(self) -> str:
        """Valida a titularidade do sistema decodificando a assinatura."""
        return base64.b64decode(self.__license__).decode("utf-8")

    def chave_publica_pem(self) -> bytes:
        """Devolve a chave pública em PEM, para compartilhar com quem sela.

        A chave privada nunca sai deste objeto por esta API: quem só tem
        a pública consegue selar, mas não abrir.
        """
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def selar_conteudo(self, dados_puros: str) -> dict:
        """
        [Estratégia Sun Tzu: Ocultando o Movimento]
        Implementa a segurança híbrida: AES-256-GCM (Dados) + RSA (Chave).

        Uma chave AES aleatória de 256 bits é gerada por mensagem, usada
        no modo GCM (confidencialidade + integridade autenticada, sem
        padding) e selada com RSA-OAEP usando SHA-256.

        Retorna o pacote {"corpo", "selo", "nonce", "tag"}:
        - corpo: texto cifrado (sem a tag);
        - selo: chave AES cifrada com a chave pública RSA;
        - nonce: valor único de 12 bytes desta mensagem;
        - tag: tag de autenticação de 16 bytes verificada na abertura.
        """
        if not isinstance(dados_puros, str):
            raise TypeError("dados_puros deve ser str (texto em UTF-8).")

        chave_aes = os.urandom(_CHAVE_AES_BYTES)
        nonce = os.urandom(_NONCE_BYTES)

        # AESGCM.encrypt devolve corpo + tag concatenados; separamos a
        # tag para o pacote deixar explícito o que é autenticado.
        cifrado = AESGCM(chave_aes).encrypt(
            nonce, dados_puros.encode("utf-8"), _AAD
        )
        corpo_criptografado, tag = cifrado[:-_TAG_BYTES], cifrado[-_TAG_BYTES:]

        selo_da_chave = self.public_key.encrypt(chave_aes, _oaep())

        return {
            "corpo": corpo_criptografado,
            "selo": selo_da_chave,
            "nonce": nonce,
            "tag": tag,
        }

    def abrir_conteudo(self, pacote: dict) -> str:
        """
        Restaura o dado original usando a chave privada exclusiva.

        A tag do GCM é verificada antes de qualquer texto ser entregue:
        se corpo, nonce, tag ou selo tiverem sido adulterados (nem que
        seja 1 byte), ou o pacote estiver malformado, a abertura é
        rejeitada com ERRO_INTEGRIDADE e nenhum dado parcial é devolvido.
        """
        campos = self._validar_pacote(pacote)
        if campos is None:
            return ERRO_INTEGRIDADE
        corpo, selo, nonce, tag = campos

        try:
            chave_aes = self.private_key.decrypt(selo, _oaep())
            if len(chave_aes) != _CHAVE_AES_BYTES:
                return ERRO_INTEGRIDADE
            dados_finais = AESGCM(chave_aes).decrypt(nonce, corpo + tag, _AAD)
            return dados_finais.decode("utf-8")
        except Exception:
            return ERRO_INTEGRIDADE

    def _validar_pacote(self, pacote):
        """Confere forma e tamanhos do pacote antes de tocar na chave.

        Devolve (corpo, selo, nonce, tag) como bytes, ou None se algo
        estiver fora do formato. "iv" continua aceito como apelido
        legado de "nonce"; pacotes do CBC da v1 não abrem aqui porque
        não têm tag para verificar.
        """
        if not isinstance(pacote, dict):
            return None

        corpo = pacote.get("corpo")
        selo = pacote.get("selo")
        nonce = pacote.get("nonce", pacote.get("iv"))
        tag = pacote.get("tag")

        for campo in (corpo, selo, nonce, tag):
            if not isinstance(campo, (bytes, bytearray, memoryview)):
                return None

        corpo, selo, nonce, tag = (
            bytes(corpo),
            bytes(selo),
            bytes(nonce),
            bytes(tag),
        )

        if len(nonce) != _NONCE_BYTES or len(tag) != _TAG_BYTES:
            return None
        # O selo RSA-OAEP tem exatamente o tamanho do módulo da chave.
        if len(selo) != self.private_key.key_size // 8:
            return None

        return corpo, selo, nonce, tag


if __name__ == "__main__":
    astraea = AstraeaCipher()
    print(f"Sistema Ativo: {astraea.verificar_autoria()}")

    msg = "A lógica é a única bússola dentro do labirinto."
    envelope = astraea.selar_conteudo(msg)
    print(f"Mensagem Recuperada: {astraea.abrir_conteudo(envelope)}")
