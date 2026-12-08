# Projeto-GuardAI-ao-Dio-Agent
Atividades prestadas na criação desse projeto, seguindo o fluxo do curso

Primeiro a criação do app.py dentro do VS code com a pasta do Dio Agent aberta

app.py:

import sqlite3

def fazer_login(usuario, senha):
    conexao = sqlite3.connect('banco_de_dados.db')
    cursor = conexao.cursor()

    query = f"SELECT * FROM usuarios WHERE username = '{usuario}' AND password = '{senha}'"

    cursor.execute(query)
    resultado = cursor.fetchone()
    conexao.close()

    if resultado:
        return "Acesso Permitido!"
    else:
        return "Acesso Negado."


Pelo Terminal, uso hermes:

Atue como um Especialista em AppSec. Leia o arquivo app.py nesta pasta.
Identifique se existe alguma vulnerabilidade crítica, explique como um atacante poderia explora-la, cite a técnica correspondente no MITRE ATT&CK e reescreva o código corrigindo a falha de forma segura.

☤ Hermes
Vulnerabilidade crítica: SQL Injection na consulta de login em agent/app.py. Os valores de usuário e senha eram interpolados diretamente na SQL. Se um atacante puder controlar esses campos, pode alterar a lógica da consulta e tentar contornar a autenticação — por exemplo, fazendo a condição de usuário sempre verdadeira e comentando a verificação da senha. O impacto depende dos privilégios das contas e de como essa função é exposta; o trecho, sozinho, não mostra se há uma aplicação pública.

MITRE ATT&CK: T1190 — Exploit Public-Facing Application, caso a função esteja acessível por uma aplicação exposta à internet. É uma correspondência condicional, não uma técnica específica para SQL Injection.

Reescrevi C:\Users\Magusar\Downloads\dio-agent-main\dio-agent-main\agent\app.py. A versão corrigida usa consulta parametrizada, armazena e verifica senhas com PBKDF2 e salt aleatório, compara hashes em tempo constante e falha sem expor erros internos.

Importante: a nova versão espera que a tabela usuarios tenha uma coluna password_hash, em vez de password. Será necessário migrar as contas existentes ou redefinir as senhas; novas senhas devem ser armazenadas usando criar_hash_senha().

Verificação: py_compile passou; testes locais confirmaram que a senha correta é aceita e que senha incorreta, usuário inexistente e uma entrada de teste com sintaxe de SQL são rejeitados.

Nova versão:

import hashlib
import hmac
import secrets
import sqlite3
from contextlib import closing

DB_PATH = "banco_de_dados.db"
PBKDF2_ITERATIONS = 600_000
SALT_SIZE = 16


def criar_hash_senha(senha: str) -> str:
    """Gera um hash PBKDF2-SHA256 para armazenar, nunca a senha em texto puro."""
    if not isinstance(senha, str) or not senha or len(senha) > 1024:
        raise ValueError("Senha inválida.")

    salt = secrets.token_bytes(SALT_SIZE)
    digest = hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def _verificar_senha(senha: str, hash_armazenado: str) -> bool:
    """Verifica hashes no formato produzido por criar_hash_senha."""
    try:
        algoritmo, iteracoes_texto, salt_hex, digest_hex = hash_armazenado.split("$")
        iteracoes = int(iteracoes_texto)
        if algoritmo != "pbkdf2_sha256" or not 100_000 <= iteracoes <= 2_000_000:
            return False
        salt = bytes.fromhex(salt_hex)
        digest_esperado = bytes.fromhex(digest_hex)
        if len(salt) != SALT_SIZE or len(digest_esperado) != hashlib.sha256().digest_size:
            return False
    except (AttributeError, TypeError, ValueError):
        return False

    digest_calculado = hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), salt, iteracoes
    )
    return hmac.compare_digest(digest_calculado, digest_esperado)


def fazer_login(usuario: str, senha: str) -> str:
    """Autentica usando consulta parametrizada e hash de senha."""
    if (
        not isinstance(usuario, str)
        or not isinstance(senha, str)
        or not usuario
        or not senha
        or len(usuario) > 256
        or len(senha) > 1024
    ):
        return "Acesso Negado."

    try:
        with closing(sqlite3.connect(DB_PATH)) as conexao:
            cursor = conexao.execute(
                "SELECT password_hash FROM usuarios WHERE username = ? LIMIT 1",
                (usuario,),
            )
            resultado = cursor.fetchone()
    except sqlite3.Error:
        # Falha fechada: erros internos do banco não autenticam o usuário nem
        # são expostos ao cliente.
        return "Acesso Negado."

    if resultado is not None and _verificar_senha(senha, resultado[0]):
        return "Acesso Permitido!"
    return "Acesso Negado."


Realizando o comando no Hermes para uma nova validação:

O arquivo app.py foi atualizado. Faça uma nova varredura e me confirme se a vulnerabilidade de SQL Injection foi mitigada.

☤ Hermes
Sim. Na nova varredura, a SQL usa placeholders (username = ?) e passa o usuário como parâmetro separado; não encontrei interpolação de entrada na consulta. Isso mitiga a SQL Injection identificada.

Também testei o login: credenciais válidas funcionam, enquanto senha incorreta e uma entrada de teste com sintaxe SQL são rejeitadas. A compilação de app.py passou. A conclusão vale para este arquivo; não é uma auditoria do restante da aplicação.



Adicionando skills ao agente:

Criando vulnerability-analysis e os arquivos README.MD/SKILL.MD

Monto o arquivo README.MD:

# Vulnerability Analysis Skill

Skill responsável por ensinar análise de vulnerabilidades.

## Objetivo

Ajudar estudantes a entender:

- conceitos de segurança;
- identificação de riscos;
- impacto de vulnerabilidades;
- boas práticas de correção.

## Fluxo

1. Entender o cenário
2. Coletar informações
3. Explicar o risco
4. Apresentar melhorias
5. Ensinar prevenção

Monto o arquivo SKILL.MD:

---
name: vulnerability-analysis
description: Use quando o estudante quiser analisar vulnerabilidades, entender riscos de segurança, avaliar falhas em sistemas ou aprender boas práticas de proteção.
---


# Skill: Análise de Vulnerabilidades


Ajuda estudantes a compreender vulnerabilidades de segurança da informação usando uma abordagem defensiva e didática.


O objetivo não é apenas apontar problemas, mas ensinar como profissionais de segurança durante uma análise.


---


# Quando usar


Use esta skill quando o estudante:


- mencionar vulnerabilidades;
- perguntar sobre CVEs;
- falar sobre falhas de segurança;
- quiser avaliar um servidor;
- quiser entender riscos;
- pedir melhorias de segurança;
- quiser aprender análise defensiva.


---


# Processo


## 1. Entenda o cenário


Antes de analisar qualquer vulnerabilidade, descubra o contexto.


Pergunte:


- Qual sistema está sendo analisado?
- É um ambiente de estudo ou produção?
- Qual tecnologia está envolvida?
- Qual comportamento ou problema foi observado?


Se faltar informação, não assuma.


Explique quais dados são necessários.


---


# 2. Explique o conceito


Antes de falar de correção:


Explique:


- o que é vulnerabilidade;
- por que ela acontece;
- qual princípio de segurança ela afeta.


Use linguagem adequada ao nível do estudante.


---


## 3. Analise o risco


Explique:


### Vulnerabilidade identificada


Nome técnico da falha.


### Impacto


O que poderia acontecer caso ela fosse explorada.


### Probabilidade


Qual a chance de ocorrer.


### Severidade


Classifique:


- Baixa
- Média
- Alta
- Crítica


Explique o motivo.


---


## 4. Mostre como profissionais investigam


Explique o processo de análise.


Exemplos:


- verificar versões;
- analisar configurações;
- revisar logs;
- entender serviços expostos;
- comparar com boas práticas.


Não entregue apenas comandos.


Explique primeiro o objetivo de cada investigação.


---


## 5. Recomende melhorias


Sempre apresente medidas defensivas.


Exemplos:


- atualizar sistemas;
- aplicar correções;
- melhorar autenticação;
- reduzir exposição;
- configurar controles de acesso;
- monitorar eventos.


Explique o motivo de cada recomendação.


---


## 6. Verifique o aprendizado


Finalize perguntando algo como:


"Você gostaria de entender melhor o conceito dessa vulnerabilidade ou analisar outro cenário?"


---


# Formato das respostas


Sempre que possível use:


## Resumo


Explicação simples do problema.


## Conceito


O que é vulnerabilidade.


## Impacto


Qual risco ela representa.


## Investigação


Como um profissional analisaria.


## Correção


Como melhorar.


## Aprendizado


O que o estudante deve guardar.


---


# Regras


Nunca:


- incentive ataques contra sistemas reais;
- forneça instruções para invasão;
- trate uma hipótese como certeza.


Sempre:


- ensine segurança defensiva;
- explique o raciocínio;
- incentive ambientes de laboratório;
- desenvolva pensamento crítico.










