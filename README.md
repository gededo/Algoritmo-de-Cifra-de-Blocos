
# Criptografia de Arquivos com Cifra de Bloco Simétrica (32 bits)

## Descrição

Este projeto implementa uma cifra de bloco simétrica desenvolvida para fins acadêmicos.

A solução utiliza:

* Blocos de 32 bits (4 bytes)
* 16 rodadas de transformação
* Geração de subchaves por rodada
* Operações de confusão e difusão
* Modo de operação CBC (Cipher Block Chaining)
* Padding PKCS#7
* Criptografia baseada em senha

O objetivo é demonstrar conceitos fundamentais de criptografia de blocos, incluindo efeito avalanche, expansão de chave, substituição, permutação e encadeamento de blocos.

---

## Estrutura do Projeto

```
.
├── main.py
├── cripto.py
├── input/
└── output/
```

### Diretórios

#### input/

Contém os arquivos que serão processados.

#### output/

Recebe os arquivos gerados após criptografia ou descriptografia.

---

## Funcionamento

Ao executar o programa, o usuário escolhe uma das operações:

```
1 - Criptografar
2 - Descriptografar
```

Em seguida, informa uma chave (senha) utilizada na geração das chaves criptográficas internas.

---

## Execução

### Criptografar

1. Coloque os arquivos na pasta `input`.
2. Execute o programa.
3. Escolha a opção:

```
1
```

4. Informe a chave.

Exemplo:

```
Qual a chave: minha_senha
```

Os arquivos criptografados serão gravados na pasta `output` com extensão:

```
arquivo.encrypt
```

---

### Descriptografar

1. Coloque os arquivos `.encrypt` na pasta `input`.
2. Execute o programa.
3. Escolha a opção:

```
2
```

4. Informe a mesma chave utilizada na criptografia.

Os arquivos descriptografados serão gravados na pasta `output` com extensão:

```
arquivo.decrypt
```

---

## Componentes Criptográficos

### Geração da Chave Mestre

A senha fornecida pelo usuário é transformada em uma chave de 32 bits através de operações de:

* XOR
* Multiplicação modular
* Rotações de bits

---

### Expansão de Chaves

A chave mestre gera uma sequência de subchaves utilizadas nas 16 rodadas da cifra.

Cada rodada utiliza uma chave diferente para aumentar a segurança e a dispersão dos dados.

---

### Confusão

Implementada pela função:

```python
substitute()
```

A substituição modifica cada byte utilizando operações dependentes da chave da rodada.

Objetivo:

* Ocultar relações entre texto plano e texto cifrado.

---

### Difusão

Implementada pela função:

```python
permute()
```

Realiza:

* Mistura entre bytes vizinhos
* Rotações globais dos bits

Objetivo:

* Propagar pequenas alterações por todo o bloco.

---

### Efeito Avalanche

A combinação de:

* XOR com chave
* Substituição
* Permutação
* Múltiplas rodadas

faz com que pequenas alterações na entrada gerem grandes alterações na saída.

---

## Modo CBC

O projeto utiliza CBC (Cipher Block Chaining).

Fluxo:

```
Bloco Atual
      XOR
Bloco Cifrado Anterior
      ↓
Criptografia
      ↓
Novo Bloco Cifrado
```

Características:

* Blocos iguais produzem saídas diferentes.
* Reduz padrões visíveis na criptografia.
* Aumenta a segurança em comparação ao modo ECB.

O primeiro bloco utiliza um Vetor de Inicialização (IV) derivado da chave.

---

## Padding

Arquivos cujo tamanho não seja múltiplo de 4 bytes recebem preenchimento PKCS#7.

Exemplo:

```
Dados: 3 bytes
Padding: 1 byte
```

O preenchimento é removido automaticamente durante a descriptografia.

---

## Extensões Geradas

### Criptografia

```
arquivo.txt
↓
arquivo.encrypt
```

### Descriptografia

```
arquivo.encrypt
↓
arquivo.decrypt
```

---

## Limitações

Este projeto foi desenvolvido para fins educacionais e acadêmicos.

Não deve ser utilizado para proteção de informações sensíveis em ambientes reais de produção.

Algumas limitações:

* Blocos de apenas 32 bits
* IV derivado da chave em vez de aleatório
* Não utiliza algoritmos padronizados pelo mercado
* Não possui autenticação ou verificação de integridade

Para aplicações reais recomenda-se utilizar algoritmos consolidados como:

* AES-256
* ChaCha20-Poly1305

através de bibliotecas especializadas.

---

## Requisitos

* Python 3.10 ou superior

Bibliotecas utilizadas:

```python
os
```

Nenhuma dependência externa é necessária.

---

## Licença

Projeto desenvolvido para fins acadêmicos e educacionais.
