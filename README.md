# multivendor-network-automation

# Multivendor Network Automation

## O Problema (Contexto)
Em um ambiente de infraestrutura contemporâneo, a configuração manual de dispositivos de rede (como roteadores, switches e firewalls) resulta em uma lentidão nas operações e uma possibilidade de erros humanos.  A hora que o time de engenharia perde acessando via SSH dezenas de equipamentos para fazer uma simples regra de firewall ou um backup, é hora que não se ganha de volta.

## A Solução (Arquitetura Simples)
Este repositório reúne scripts em Python voltados à orquestração e automação da gestão de redes de diversos fabricantes. A ferramenta acessa os dispositivos de forma remota, realiza coletas de dados (como exportação de configurações) e aplica padronizações em massa e de maneira segura, através de protocolos como SSH e APIs REST.

## Tecnologias Utilizadas
* **Python 3.x**
* **Netmiko / Paramiko:** Para conexões seguras via SSH.
* **python-dotenv:** Para gestão de credenciais seguras.
* **os & sys:** Manipulação de caminhos e arquivos de log.

## Pré-requisitos e Como Executar

1. **Clone este repositório:**
   `git clone https://github.com/seu-usuario/multivendor-network-automation.git`
2. **Crie um ambiente virtual (recomendado):**
   `python -m venv venv` e ative-o com `source venv/bin/activate` (Linux) ou `venv\Scripts\activate` (Windows).
3. **Instale as dependências:**backup
   `pip install -r requirements.txt`
4. **Configuração de Variáveis (Segurança):**
   Crie um arquivo chamado `.env` na raiz do projeto e adicione suas variáveis de ambiente:
   `ROUTER_USER=admin`
   `ROUTER_PASS=sua_senha_segura`
5. **Execute o script desejado:**
   `python scripts/nome.py`
