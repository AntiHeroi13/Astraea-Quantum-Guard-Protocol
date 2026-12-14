# 🛡️ Astraea: Quantum-Guard Protocol

> "A estratégia de Sun Tzu vence batalhas; a lógica de Musashi vence duelos; Astraea protege o futuro."

Este projeto é um **Sistema de Segurança Híbrido** desenvolvido para garantir a máxima proteção de dados. Ele combina a robustez da criptografia clássica com a resiliência necessária contra a futura ameaça da computação quântica.

## 🛠️ Tecnologia e Lógica Aplicada

| Pilar | Conceito | Implementação Técnica |
| :--- | :--- | :--- |
| **Precisão** | Lógica de Musashi | Código otimizado para hardware de baixo consumo (PC comum). |
| **Estratégia** | Doutrina Sun Tzu | Antecipação de erros e proteção de metadados críticos. |
| **Resiliência** | Pós-Quântico | Criptografia AES-256-GCM para a blindagem dos dados. |
| **Segurança** | Assimétrica | RSA-2048 com Padding OAEP (SHA-256) para troca de chaves. |

## 🚀 Funcionalidades Principais

- **Digital Envelope:** A chave de acesso é selada por uma camada clássica enquanto o dado é blindado por uma camada quântica.
- **Eficiência Total:** Projetado para rodar de forma leve em qualquer plataforma (Windows/Android).
- **Integridade Autenticada:** A tag do AES-GCM detecta qualquer adulteração do pacote — nem 1 byte alterado passa.
- **Patente Digital:** Assinatura do desenvolvedor registrada no código.

## 🔐 O que mudou na v2 (branch `astraea-v2`)

A v1 usava AES-256 em modo CBC com padding PKCS7. O CBC só esconde o
conteúdo: ele **não autentica** os dados, então adulterações no corpo
cifrado não eram detectadas de forma confiável (e o padding abre espaço
para ataques de *padding oracle*).

A v2 troca o CBC por **AES-256-GCM**:

- chave AES aleatória de 256 bits por mensagem, selada com RSA-OAEP (SHA-256);
- nonce único de 12 bytes por mensagem;
- tag de autenticação de 16 bytes, verificada **antes** de entregar o texto;
- sem padding — o corpo cifrado tem o mesmo tamanho do texto puro.

O pacote selado agora é `{"corpo", "selo", "nonce", "tag"}` (antes era
`{"corpo", "selo", "iv"}`). A API continua a mesma:
`selar_conteudo(texto)` e `abrir_conteudo(pacote)`. Pacotes selados pela
v1 não abrem na v2, porque não têm tag para verificar.

> **Nota honesta sobre o "Quantum-Guard":** o AES-256 é a parte resistente
> a computadores quânticos, mas o RSA-2048 que protege a chave AES ainda
> não é pós-quântico. O próximo passo planejado é o encapsulamento híbrido
> X25519 + ML-KEM-768 (FIPS 203).

## ▶️ Como usar

```bash
pip install -r requirements.txt
python astraea_alpha.py
```

```python
from astraea_alpha import AstraeaCipher

astraea = AstraeaCipher()
pacote = astraea.selar_conteudo("mensagem secreta")
print(astraea.abrir_conteudo(pacote))  # mensagem secreta
```

## 🧪 Testes

```bash
pip install pytest
pytest
```

Os testes cobrem ida-e-volta, adulteração de 1 byte em corpo/tag/nonce/selo
(todos rejeitados) e abertura com a chave errada.

---
**Desenvolvedor:** Thiago Almeida Santos Oliveira  
**Engenharia de Software - Unicesumar**
