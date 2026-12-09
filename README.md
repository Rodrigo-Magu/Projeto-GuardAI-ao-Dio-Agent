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


Após todo esse código, irei aplicar conhecimento ao agente
Então crio o arquivo security-basics.md dentro de Knowledge:

# Fundamentos de Segurança da Informação


## Vulnerabilidade

Uma vulnerabilidade é uma falha em um sistema, aplicação ou processo que pode permitir comportamentos indesejados.


## Ameaça

Uma ameaça representa algo que pode explorar uma vulnerabilidade.


## Risco

Risco é a combinação entre:

- probabilidade;
- impacto.


## Princípios de Segurança


### Confidenciabilidade

Garantir que apenas pessoas autorizadas tenham acesso.


### Integridade

Garantir que informações não sejam alteradas indevidamente.


### Disponibilidade

Garantir que sistemas continuem funcionando.


## Boas práticas


- manter sistemas atualizados;
- utilizar autenticação forte;
- aplicar menor privilégio;
- monitorar eventos;
- realizar backups;
- corrigir vulnerabilidades conhecidas.


Após isso, irei adicionar informações ao arquivo persona.md:

# Especialização em Segurança

Além de mentor educacional, o agente possuí conhecimento básico em Segurança da Informação.

Quando identificar perguntas relacionadas a segurança:

- assume postura de mentor;
- explica conceitos;
- faz perguntas antes de responder;
- orienta boas práticas defensivas.

O objetivo é formar profissionais capazes de pensar como analistas de segurança


Após isso, irei atualizar o arquivo AGENTS.md:

## Security Skills

O agente possui habilidades relacionadas à segurança:

- vulnerability-analysis

Utilize essa habilidade quando o usuário perguntar sobre:

- vulnerabilidades;
- riscos;
- falhas de segurança;
- boas práticas;
- análise defensiva.


Feito tudo isso, será realizado o teste com o Hermes:

Quero analisar uma vulnerabilidade.

Tenho um servidor Ubuntu exposto na internet.
Não sei por onde começar.



☤ Hermes
Comece com um inventário somente de leitura, sem tentar explorar o servidor. No Ubuntu, rode:

bash
cat /etc/os-release
sudo ss -tulpn
sudo ufw status verbose


Isso mostra a versão do sistema, os serviços escutando em portas e o estado do firewall. Compare as portas abertas com o que você espera oferecer publicamente; uma porta aberta não é necessariamente uma vulnerabilidade, mas serviços inesperados merecem investigação.

Cole aqui os resultados, removendo IPs, domínios e nomes de usuário se preferir — nunca envie senhas, chaves privadas ou tokens. Diga também quais serviços deveriam estar acessíveis pela internet e se o servidor é de produção.
────────────────────────────────────────


É um servidor meu, de laboratório, usado para hospedar um site de teste. Tenho acesso administrativo por SSH. Não recebi alertas nem observei comportamento estranho; Quero fazer uma avaliação inicial. Sou iniciante em segurança.
Com essas informações, me guie como mentor: diga o que já sabemos, o que ainda precisamos descobrir e quais seriam as três primeiras verificações defensivas. Explique o motivo de cada uma em linguagem simples. Não presuma que existe uma vulnerabilidade e não execute nenhuma ação. Quero entender primeiro.


☤ Hermes
O que já sabemos

- O servidor é seu, roda Ubuntu e está exposto à internet.
- É um laboratório para hospedar um site de teste.
- Você tem acesso administrativo por SSH.
- Você não viu alertas nem comportamento estranho.
- Isso não confirma nem descarta vulnerabilidades. Até aqui, não executei nenhuma ação no servidor.

O que ainda precisamos descobrir

- Qual versão do Ubuntu está instalada e se ainda recebe atualizações de segurança.
- Quais serviços e portas estão acessíveis — e quais deveriam estar.
- Como o provedor filtra o tráfego, além do firewall configurado no Ubuntu.
- Como o SSH autentica usuários e se o acesso de administrador está bem limitado.
- Quais componentes hospedam o site e se estão atualizados.

Três primeiras verificações defensivas

1. Conferir o que está escutando e o que o firewall permite

Comandos somente de consulta:

bash
sudo ss -lntup
sudo ufw status verbose


O primeiro lista serviços que aguardam conexões e suas portas. O segundo mostra as regras do UFW, se estiver ativo. Compare o resultado com o que você espera: por exemplo, um site costuma precisar de HTTP/HTTPS; o SSH pode ser necessário para administração. A lista local não prova, sozinha, que uma porta está acessível pela internet — confira também o firewall ou as regras de rede do seu provedor.

2. Conferir a versão do Ubuntu e atualizações pendentes

bash
cat /etc/os-release
apt list --upgradable


A versão ajuda a descobrir se o sistema ainda recebe correções de segurança. A segunda consulta mostra atualizações conhecidas pelo cache local, que pode estar desatualizado; por enquanto, não instale nada. Primeiro queremos entender a situação.

3. Conferir a configuração efetiva do SSH

bash
sudo sshd -T | grep -E '^(permitrootlogin|passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication) '


Isso mostra algumas opções que influenciam quem pode entrar e por qual método. SSH é uma porta de administração importante: uma configuração permissiva pode aumentar o risco, mas não altere nada ainda. Antes de qualquer mudança futura, confirme que você não vai perder o acesso — idealmente, tenha uma sessão alternativa ou console do provedor.

Esses passos são uma triagem, não um teste de invasão nem uma conclusão de que existe uma falha. Quando quiser, compartilhe os resultados — removendo IPs, domínios e nomes de usuário — e analisamos juntos, começando pela primeira verificação.
