# 🛡️ Astraea: Quantum-Guard Protocol

> "A estratégia de Sun Tzu vence batalhas; a lógica de Musashi vence duelos; Astraea protege o futuro."

Sistema de segurança híbrido em Python: **AES-256-GCM** cifra o conteúdo
com uma chave aleatória única por mensagem, e **RSA-OAEP (SHA-256)** sela
essa chave para o dono do par de chaves. A tag do GCM autentica o pacote
antes de qualquer texto ser entregue — nem 1 byte adulterado passa.

## 🛠️ Tecnologia e lógica aplicada

| Pilar | Conceito | Implementação técnica |
| :--- | :--- | :--- |
| **Precisão** | Lógica de Musashi | Código leve, roda em PC comum. |
| **Estratégia** | Doutrina Sun Tzu | Validação do pacote antes de tocar na chave; erro único sem pistas. |
| **Resiliência** | Pós-quântico (parcial) | AES-256-GCM na blindagem dos dados. |
| **Segurança** | Assimétrica | RSA-2048 (ou maior) com OAEP/SHA-256 para o envelope da chave. |

## ▶️ Como usar

Requer Python 3.11+.

```bash
pip install -r requirements.txt
python astraea_alpha.py
```

```python
from astraea_alpha import AstraeaCipher

astraea = AstraeaCipher()              # RSA-2048; aceita key_size=3072
pacote = astraea.selar_conteudo("mensagem secreta")
print(astraea.abrir_conteudo(pacote))  # mensagem secreta

# Chave pública em PEM, para compartilhar com quem vai selar:
pem = astraea.chave_publica_pem()
```

O pacote selado é um dicionário `{"corpo", "selo", "nonce", "tag"}`, todos
em bytes:

- `corpo` — texto cifrado, sem padding (mesmo tamanho do texto puro);
- `selo` — chave AES de 256 bits cifrada com a chave pública RSA;
- `nonce` — valor único de 12 bytes da mensagem;
- `tag` — tag de autenticação de 16 bytes, verificada na abertura.

Se qualquer campo for adulterado, estiver malformado ou a chave privada
não for a correspondente, `abrir_conteudo` devolve a mensagem única
`ERRO: Violação de integridade detetada.` e nenhum dado parcial.

## 🔐 Histórico e limites honestos

- A v1 usava AES-256-CBC com PKCS7, que esconde o conteúdo mas **não
  autentica** — adulteração não era detectada de forma confiável e o
  padding abre espaço para *padding oracle*. A v2 trocou para
  **AES-256-GCM** com nonce de 12 bytes, tag de 16 bytes e AAD que
  vincula o pacote a esta versão do protocolo. Pacotes da v1 não abrem
  na v2, porque não têm tag para verificar.
- **O "Quantum-Guard" ainda é parcial:** o AES-256 é a parte resistente
  a computadores quânticos, mas o RSA que protege a chave AES **não é
  pós-quântico**. O próximo passo planejado é o encapsulamento híbrido
  X25519 + ML-KEM-768 (FIPS 203) — ainda não implementado aqui.
- Cada `AstraeaCipher()` gera um par de chaves novo em memória. Este
  módulo **não salva nem carrega chaves**: guardar a chave privada com
  segurança (arquivo protegido, cofre de segredos) é responsabilidade
  de quem usa. Sem a chave privada correspondente, o pacote não abre —
  nem para o dono.
- Não é um produto auditado nem substitui bibliotecas de mensageria
  segura estabelecidas (Signal Protocol, age, libsodium) para uso em
  produção. É um projeto de estudo e portfólio, com testes.

## 🧪 Testes

```bash
pip install -r requirements.txt pytest
pytest
```

Os testes cobrem ida-e-volta (vazio, unicode, texto longo), formato do
pacote, chave/nonce novos por mensagem, adulteração de 1 byte em
corpo/tag/nonce/selo, chave errada, pacote incompleto/malformado, tipos
e tamanhos inválidos e exportação da chave pública. O GitHub Actions roda
a suíte em Python 3.11, 3.12 e 3.13 a cada push na `main` e em cada PR.

## 📦 Dependências

- [`cryptography`](https://cryptography.io/) `>=51.0.1` — única
  dependência de execução. Mantenha atualizada: é ela que fornece os
  primitivos criptográficos.

---
**Desenvolvedor:** Thiago Almeida Santos Oliveira
**Engenharia de Software - Unicesumar**
