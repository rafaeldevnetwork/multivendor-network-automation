"""CLI de auditoria e configuração de MikroTik RouterOS (v6 e v7) via SSH.

Detecta a versão do RouterOS e usa o banco de comandos correspondente, pois a
sintaxe de BGP, OSPF e filtros de roteamento difere entre v6 e v7. A senha é
lida de forma interativa (ou de ROUTER_PASS) e nunca é gravada em disco; apenas
a saída dos comandos de auditoria é salva em AUDIT_EVIDENCE_DIR.

Mensagens de progresso/erro de conexão e auditoria usam ``logging`` (stderr);
menus, prompts e resultados interativos continuam em stdout.
"""
import getpass
import logging
import os
import re
from datetime import datetime
from typing import TYPE_CHECKING, Dict, Optional

from netmiko import ConnectHandler, NetmikoTimeoutException, NetmikoAuthenticationException

if TYPE_CHECKING:
    from netmiko.base_connection import BaseConnection

# python-dotenv é opcional: sem ele, apenas variáveis já exportadas no ambiente valem.
try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    load_dotenv = None

logger = logging.getLogger("mikrotik_auditor")

DEFAULT_SSH_PORT = 22
# Equipamentos MikroTik respondem devagar a comandos extensos; fator 2 dobra os delays do Netmiko.
SSH_GLOBAL_DELAY_FACTOR = 2
DEFAULT_EVIDENCE_DIR = "evidencias_auditoria"

# ==========================================
# BANCO DE COMANDOS (Command Bank)
# ==========================================
# Estrutura centralizada que mapeia as diferenças de sintaxe
# entre as versões 6 e 7 do MikroTik RouterOS.
COMMAND_BANK = {
    'v6': {
        'bgp_config': '/routing bgp instance print detail',
        'bgp_peers': '/routing bgp peer print detail',
        'ospf_networks': '/routing ospf network print detail',
        'routing_filters': '/routing filter print detail',
        'ipv6_routes': '/ipv6 route print detail'
    },
    'v7': {
        'bgp_config': '/routing bgp connection print detail',
        'bgp_peers': '/routing bgp session print detail',
        'ospf_networks': '/routing ospf interface-template print detail',
        'routing_filters': '/routing filter rule print detail',
        'ipv6_routes': '/ipv6 route print detail'
    }
}

# ==========================================
# BANCO DE COMANDOS DE CONFIGURAÇÃO
# ==========================================
CONFIG_COMMAND_BANK = {
    'v6': {
        '1': ('Alterar o nome do roteador (Identity)', '/system identity set name="{nome}"'),
        '2': ('Configurar IP em uma interface', '/ip address add address="{ip}/{mascara}" interface="{interface}"'),
        '3': ('Configurar rota estática (Tabela Principal)', '/ip route add dst-address="{destino}" gateway="{gateway}"'),
        '4': ('Configuração básica BGP (ASN, Router ID)', '/routing bgp instance set default as="{asn}" router-id="{router_id}"'),
        '5': ('Configurar VLAN', '/interface vlan add name="{nome_vlan}" vlan-id="{vlan_id}" interface="{interface}"'),
        '6': ('Adicionar regra de Firewall (Drop por IP origem)', '/ip firewall filter add action=drop chain="{chain}" src-address="{src_ip}" comment="{comentario}"'),
        '7': ('Configurar rota estática com Tabela de Roteamento (Policy Routing)', '/ip route add dst-address="{destino}" gateway="{gateway}" routing-mark="{tabela}"')
    },
    'v7': {
        '1': ('Alterar o nome do roteador (Identity)', '/system identity set name="{nome}"'),
        '2': ('Configurar IP em uma interface', '/ip address add address="{ip}/{mascara}" interface="{interface}"'),
        '3': ('Configurar rota estática (Tabela Principal)', '/ip route add dst-address="{destino}" gateway="{gateway}"'),
        '4': ('Configuração básica BGP (ASN, Router ID)', '/routing bgp template set default as="{asn}" router-id="{router_id}"'),
        '5': ('Configurar VLAN', '/interface vlan add name="{nome_vlan}" vlan-id="{vlan_id}" interface="{interface}"'),
        '6': ('Adicionar regra de Firewall (Drop por IP origem)', '/ip firewall filter add action=drop chain="{chain}" src-address="{src_ip}" comment="{comentario}"'),
        '7': ('Configurar rota estática com Tabela de Roteamento (Policy Routing)', '/routing table add name="{tabela}" fib; /ip route add dst-address="{destino}" gateway="{gateway}" routing-table="{tabela}"')
    }
}

def conectar_ssh(
    host: str,
    username: str,
    password: str,
    port: int = DEFAULT_SSH_PORT,
    timeout: Optional[int] = None,
) -> Optional["BaseConnection"]:
    """
    Estabelece uma conexão SSH com um roteador MikroTik usando Netmiko.

    Args:
        host (str): Endereço IP ou hostname do roteador.
        username (str): Nome de usuário para autenticação.
        password (str): Senha para autenticação (nunca é logada).
        port (int, opcional): Porta SSH. Padrão é 22.
        timeout (int, opcional): Timeout de conexão em segundos (``conn_timeout``
            do Netmiko). Se None, mantém o padrão do Netmiko.

    Returns:
        netmiko.BaseConnection: Objeto de conexão estabelecida.
        None: Em caso de falha de autenticação ou timeout.
    """
    device = {
        'device_type': 'mikrotik_routeros',
        'host': host,
        'username': username,
        'password': password,
        'port': port,
        # Fator de delay maior para equipamentos mais lentos
        'global_delay_factor': SSH_GLOBAL_DELAY_FACTOR,
    }
    if timeout is not None:
        device['conn_timeout'] = timeout

    try:
        logger.info("Conectando em %s:%s via SSH...", host, port)
        conn = ConnectHandler(**device)
        logger.info("Conexão estabelecida com sucesso.")
        return conn
    except NetmikoAuthenticationException:
        logger.error("Falha de autenticação no host %s.", host)
    except NetmikoTimeoutException:
        logger.error("Timeout ao tentar conectar no host %s.", host)
    except Exception as e:
        logger.error("Erro desconhecido ao conectar em %s: %s", host, e)

    return None


def detectar_versao(conn: "BaseConnection") -> Optional[str]:
    """
    Executa '/system resource print' no roteador e identifica se o
    RouterOS é versão 6 ou 7 usando expressões regulares.

    Args:
        conn (netmiko.BaseConnection): Conexão SSH ativa com o roteador.

    Returns:
        str: Retorna 'v6' ou 'v7' com base na versão detectada.
        None: Se não for possível determinar a versão.
    """
    logger.info("Detectando a versão do RouterOS...")

    # Envia o comando para capturar os resources
    saida = conn.send_command('/system resource print')

    # Regex para buscar a linha de "version: " e extrair o número principal
    # Exemplo alvo: version: 6.48.6 (long-term) ou version: 7.12.1
    match = re.search(r'version:\s*(6|7)\.', saida)

    if match:
        versao = f"v{match.group(1)}"
        logger.info("Versão detectada: %s", versao)
        return versao
    else:
        logger.error("Não foi possível identificar a versão a partir do comando.")
        return None


def auditar_recursos(conn: "BaseConnection", versao: str) -> Dict[str, str]:
    """
    Executa os comandos de auditoria definidos no COMMAND_BANK de acordo
    com a versão do RouterOS detectada no equipamento.

    Args:
        conn (netmiko.BaseConnection): Conexão SSH ativa com o roteador.
        versao (str): Versão detectada ('v6' ou 'v7').

    Returns:
        dict: Dicionário contendo o nome da feature como chave e
              a saída em texto da auditoria como valor.
    """
    resultados = {}
    
    if versao not in COMMAND_BANK:
        logger.error("Nenhuma biblioteca de comandos definida para a versão: %s", versao)
        return resultados

    comandos = COMMAND_BANK[versao]

    logger.info("Iniciando auditoria...")
    for chave, comando in comandos.items():
        logger.info("Coletando %s...", chave)
        try:
            # Envia o comando, aumentando delay para garantir que comandos
            # grandes terminem de ser paginados (o netmiko trata isso no Mikrotik).
            saida = conn.send_command(comando)
            resultados[chave] = saida
        except Exception as e:
            resultados[chave] = f"Erro ao executar comando '{comando}': {e}"
            logger.error("Erro em %s.", chave)

    return resultados


def salvar_evidencias(host: str, resultados: Dict[str, str]) -> Optional[str]:
    """
    Salva os resultados da auditoria em um arquivo de texto puro.
    
    Args:
        host (str): IP ou hostname do equipamento para nomear o arquivo.
        resultados (dict): Dicionário com os resultados dos comandos executados.

    Returns:
        str: Caminho absoluto ou relativo do arquivo salvo.
        None: Se não houver resultados para salvar.

    A saída real do roteador (usuários, regras de firewall etc.) fica neste
    arquivo; o diretório (AUDIT_EVIDENCE_DIR) deve permanecer fora do Git.
    """
    if not resultados:
        logger.error("Sem resultados para salvar.")
        return None

    # Criação do diretório de evidências caso não exista
    pasta_evidencias = os.getenv("AUDIT_EVIDENCE_DIR", "").strip() or DEFAULT_EVIDENCE_DIR
    os.makedirs(pasta_evidencias, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    nome_arquivo = f"{pasta_evidencias}/auditoria_{host}_{timestamp}.txt"

    logger.info("Salvando evidências em %s...", nome_arquivo)

    with open(nome_arquivo, "w", encoding="utf-8") as f:
        f.write("====================================================\n")
        f.write("RELATÓRIO DE AUDITORIA - MIKROTIK ROUTEROS\n")
        f.write(f"Host: {host}\n")
        f.write(f"Data: {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}\n")
        f.write("====================================================\n\n")
        
        for chave, texto in resultados.items():
            f.write(f"--- [ {chave.upper()} ] ---\n")
            f.write(f"{texto}\n\n")
            f.write("----------------------------------------------------\n\n")

    logger.info("Evidências salvas com sucesso.")
    return nome_arquivo


def realizar_auditoria_completa(
    host: str,
    username: str,
    password: str,
    port: int = DEFAULT_SSH_PORT,
    timeout: Optional[int] = None,
) -> bool:
    """
    Função orquestradora que une todas as funções atômicas para
    realizar o fluxo completo de auditoria no roteador MikroTik.
    
    Args:
        host (str): Endereço IP ou hostname do roteador.
        username (str): Nome de usuário para autenticação.
        password (str): Senha para autenticação.
        port (int, opcional): Porta SSH. Padrão é 22.
        timeout (int, opcional): Timeout de conexão em segundos; None usa o padrão do Netmiko.

    Returns:
        bool: True se o fluxo ocorreu com sucesso, False caso contrário.
    """
    conn = conectar_ssh(host, username, password, port, timeout)

    if not conn:
        return False

    try:
        versao = detectar_versao(conn)
        
        if not versao:
            return False

        resultados = auditar_recursos(conn, versao)
        
        if resultados:
            salvar_evidencias(host, resultados)
            return True
        else:
            return False
            
    finally:
        # Sempre garantir que a conexão seja fechada
        conn.disconnect()
        logger.info("Conexão SSH encerrada.")


def menu_configuracao(conn: "BaseConnection", versao: str) -> None:
    """Menu interativo: coleta os parâmetros do comando escolhido e executa após confirmação."""
    print(f"\n[*] Menu de Configuração (Detectado: {versao})")
    opcoes = CONFIG_COMMAND_BANK.get(versao, {})
    if not opcoes:
        print("[-] Nenhuma opção de configuração disponível para esta versão.")
        return

    for chave, (descricao, _) in opcoes.items():
        print(f"{chave} - {descricao}")
    print("0 - Sair")

    escolha = input("\nEscolha a opção desejada: ").strip()
    
    if escolha == '0' or escolha not in opcoes:
        print("[-] Operação cancelada ou inválida.")
        return

    descricao, comando_template = opcoes[escolha]
    print(f"\n[*] Selecionado: {descricao}")
    
    # Extrair os parâmetros necessários usando regex (tudo entre chaves {})
    parametros_necessarios = re.findall(r'\{(.*?)\}', comando_template)
    
    dados = {}
    for param in parametros_necessarios:
        valor = input(f"Digite o valor para '{param}': ").strip()
        dados[param] = valor
        
    comando_final = comando_template.format(**dados)
    print(f"\n[*] Comando a ser executado: {comando_final}")
    
    confirmar = input("Confirma a execução? (S/N): ").strip().upper()
    if confirmar == 'S':
        try:
            print("[*] Executando comando...")
            saida = conn.send_command(comando_final)
            print("[+] Sucesso!")
            if saida.strip():
                print(f"Saída: {saida}")
        except Exception as e:
            print(f"[-] Erro ao executar comando: {e}")
    else:
        print("[-] Execução cancelada pelo usuário.")


def realizar_configuracao_completa(
    host: str,
    username: str,
    password: str,
    port: int = DEFAULT_SSH_PORT,
    timeout: Optional[int] = None,
) -> bool:
    """Conecta, detecta a versão e abre o menu de configuração. Retorna False se a conexão ou a detecção falhar."""
    conn = conectar_ssh(host, username, password, port, timeout)
    if not conn:
        return False

    try:
        versao = detectar_versao(conn)
        if not versao:
            return False

        menu_configuracao(conn, versao)
        return True
    finally:
        conn.disconnect()
        logger.info("Conexão SSH encerrada.")

# ==========================================
# CONFIGURAÇÃO POR AMBIENTE
# ==========================================
def _env_value(name: str) -> str:
    """Valor da variável de ambiente, ou '' se ausente/vazia ou ainda um placeholder '<...>' do .env.example."""
    raw = os.getenv(name, "").strip()
    if raw.startswith("<") and raw.endswith(">"):
        return ""
    return raw


def _env_int(name: str, default: Optional[int], minimum: int, maximum: int) -> Optional[int]:
    """Lê um inteiro do ambiente; encerra com mensagem clara se for inválido."""
    raw = _env_value(name)
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise SystemExit(f"Variável {name}={raw!r} inválida: informe um inteiro entre {minimum} e {maximum}.")
    if not minimum <= value <= maximum:
        raise SystemExit(f"Variável {name}={raw!r} fora do intervalo permitido ({minimum}-{maximum}).")
    return value


# ==========================================
# PONTO DE ENTRADA DO SCRIPT
# ==========================================
if __name__ == "__main__":
    if load_dotenv is not None:
        # Não sobrescreve variáveis já exportadas no shell.
        load_dotenv()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )

    # ROUTER_USER/ROUTER_PASS/SSH_PORT/SSH_TIMEOUT são apenas sugestões: sem elas
    # o fluxo interativo é o mesmo de antes (porta 22, timeout padrão do Netmiko).
    SSH_PORT = _env_int("SSH_PORT", DEFAULT_SSH_PORT, 1, 65535)
    SSH_TIMEOUT = _env_int("SSH_TIMEOUT", None, 1, 3600)
    ENV_USER = _env_value("ROUTER_USER")
    ENV_PASS = os.getenv("ROUTER_PASS", "")
    if ENV_PASS.startswith("<") and ENV_PASS.endswith(">"):
        ENV_PASS = ""

    print("--- Automação MikroTik RouterOS ---")
    HOST = input("Digite o IP do roteador: ").strip()
    if ENV_USER:
        USER = input(f"Digite o usuário [{ENV_USER}]: ").strip() or ENV_USER
    else:
        USER = input("Digite o usuário: ").strip()
    if ENV_PASS:
        PASS = getpass.getpass("Digite a senha [Enter para usar ROUTER_PASS]: ") or ENV_PASS
    else:
        PASS = getpass.getpass("Digite a senha: ")

    print("\nEscolha a operação desejada:")
    print("1 - Configurar roteador")
    print("2 - Realizar auditoria de configurações")
    opcao = input("Opção (1 ou 2): ").strip()

    if opcao == "1":
        print(f"\n--- Iniciando configuração para o roteador {HOST} ---")
        realizar_configuracao_completa(HOST, USER, PASS, SSH_PORT, SSH_TIMEOUT)
        print("--- Processo de configuração finalizado. ---")
    elif opcao == "2":
        print(f"\n--- Iniciando auditoria para o roteador {HOST} ---")
        sucesso = realizar_auditoria_completa(HOST, USER, PASS, SSH_PORT, SSH_TIMEOUT)
        
        if sucesso:
            print("--- Processo concluído com sucesso! ---")
        else:
            print("--- Processo finalizado com erros. ---")
    else:
        print("\n--- Opção inválida. Encerrando. ---")
