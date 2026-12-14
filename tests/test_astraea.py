"""Testes do Astraea v2 (AES-256-GCM + envelope RSA-OAEP).

Rodar a partir da raiz do repositório:
    pip install -r requirements.txt pytest
    pytest
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from astraea_alpha import AstraeaCipher

ERRO = "ERRO: Violação de integridade detetada."


@pytest.fixture(scope="module")
def astraea():
    # Gerar o par RSA uma vez por módulo: é a parte lenta dos testes.
    return AstraeaCipher()


def adulterar(pacote, campo):
    """Devolve uma cópia do pacote com 1 byte virado no campo indicado."""
    copia = dict(pacote)
    dados = bytearray(copia[campo])
    dados[0] ^= 0x01
    copia[campo] = bytes(dados)
    return copia


def test_ida_e_volta(astraea):
    msg = "A lógica é a única bússola dentro do labirinto."
    assert astraea.abrir_conteudo(astraea.selar_conteudo(msg)) == msg


@pytest.mark.parametrize("msg", ["", "a", "x" * 10_000, "🔐 çãõ é — ütf-8"])
def test_ida_e_volta_tamanhos_e_unicode(astraea, msg):
    assert astraea.abrir_conteudo(astraea.selar_conteudo(msg)) == msg


def test_formato_do_pacote(astraea):
    pacote = astraea.selar_conteudo("segredo")
    assert set(pacote) == {"corpo", "selo", "nonce", "tag"}
    assert len(pacote["nonce"]) == 12  # nonce GCM recomendado
    assert len(pacote["tag"]) == 16    # tag de 128 bits
    # GCM não usa padding: corpo tem o mesmo tamanho do texto puro.
    assert len(pacote["corpo"]) == len("segredo".encode("utf-8"))


def test_cada_mensagem_usa_chave_e_nonce_novos(astraea):
    p1 = astraea.selar_conteudo("mesma mensagem")
    p2 = astraea.selar_conteudo("mesma mensagem")
    assert p1["nonce"] != p2["nonce"]
    assert p1["corpo"] != p2["corpo"]
    assert p1["selo"] != p2["selo"]


@pytest.mark.parametrize("campo", ["corpo", "tag", "nonce", "selo"])
def test_adulteracao_de_um_byte_e_rejeitada(astraea, campo):
    pacote = astraea.selar_conteudo("conteúdo íntegro")
    assert astraea.abrir_conteudo(adulterar(pacote, campo)) == ERRO


def test_chave_errada_nao_abre(astraea):
    outro = AstraeaCipher()
    pacote = astraea.selar_conteudo("só para o dono da chave")
    assert outro.abrir_conteudo(pacote) == ERRO


def test_pacote_incompleto_e_rejeitado(astraea):
    pacote = astraea.selar_conteudo("segredo")
    del pacote["tag"]
    assert astraea.abrir_conteudo(pacote) == ERRO
