"""Interface web (Flask) para auditoria e configuração de MikroTik RouterOS.

Cada rota da API abre uma sessão SSH efêmera com as credenciais enviadas pelo
cliente, detecta a versão do RouterOS (v6 ou v7) e seleciona o banco de
comandos correspondente, porque a sintaxe de BGP, OSPF, rotas com tabela e
filtros muda entre as duas versões. Nenhuma credencial é persistida no servidor.

Execução local: ``python app.py`` (host, porta e debug via FLASK_HOST,
FLASK_PORT e FLASK_DEBUG; ver ``.env.example`` na raiz do repositório).
"""
import logging
import os
import re
from typing import TYPE_CHECKING, Dict, List, Optional, Tuple

from flask import Flask, render_template, request, jsonify
from flask_cors import CORS
from netmiko import ConnectHandler, NetmikoTimeoutException, NetmikoAuthenticationException

if TYPE_CHECKING:
    from netmiko.base_connection import BaseConnection

# python-dotenv é opcional: sem ele, apenas variáveis já exportadas no ambiente valem.
try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    load_dotenv = None

logger = logging.getLogger(__name__)

# Padrões do servidor de desenvolvimento: loopback e debug desligado, pois o
# debugger do Werkzeug permite execução remota de código.
DEFAULT_FLASK_HOST = "127.0.0.1"
DEFAULT_FLASK_PORT = 5000
DEFAULT_FLASK_DEBUG = False

# Valores de conexão SSH usados em todas as rotas (mantidos como antes).
DEFAULT_SSH_PORT = 22
# Equipamentos MikroTik respondem devagar a comandos extensos; fator 2 dobra os delays do Netmiko.
SSH_GLOBAL_DELAY_FACTOR = 2
# Limite mínimo (s) de leitura para ferramentas de diagnóstico (ping, btest, torch...).
TOOLS_MIN_READ_TIMEOUT = 30
TOOLS_READ_TIMEOUT_MARGIN = 5

app = Flask(__name__)
CORS(app)

# ==========================================
# BANCOS DE COMANDOS
# ==========================================

# CENÁRIOS DE AUDITORIA
AUDIT_COMMAND_BANK = {
    'v6': {
        'base': {
            'recursos': '/system resource print',
            'interfaces': '/interface print detail',
            'ips': '/ip address print detail',
        },
        'borda': {
            'bgp_config': '/routing bgp instance print detail',
            'bgp_peers': '/routing bgp peer print detail',
            'filtros': '/routing filter print detail',
        },
        'concentrador': {
            'ppp_profiles': '/ppp profile print detail',
            'pppoe_servers': '/interface pppoe-server server print detail',
            'ip_pools': '/ip pool print detail',
        },
        'core': {
            'ospf_networks': '/routing ospf network print detail',
            'rotas': '/ip route print detail',
        },
        'seguranca': {
            'firewall_filter': '/ip firewall filter print detail',
            'firewall_nat': '/ip firewall nat print detail',
        },
        'acessos': {
            'usuarios': '/user print detail',
            'grupos': '/user group print detail',
            'servicos': '/ip service print detail',
        },
        'logs': {
            'logs_recentes': '/log print tail=50'
        }
    },
    'v7': {
        'base': {
            'recursos': '/system resource print',
            'interfaces': '/interface print detail',
            'ips': '/ip address print detail',
        },
        'borda': {
            'bgp_config': '/routing bgp connection print detail',
            'bgp_peers': '/routing bgp session print detail',
            'filtros': '/routing filter rule print detail',
        },
        'concentrador': {
            'ppp_profiles': '/ppp profile print detail',
            'pppoe_servers': '/interface pppoe-server server print detail',
            'ip_pools': '/ip pool print detail',
        },
        'core': {
            'ospf_interfaces': '/routing ospf interface-template print detail',
            'rotas': '/ip route print detail',
        },
        'seguranca': {
            'firewall_filter': '/ip firewall filter print detail',
            'firewall_nat': '/ip firewall nat print detail',
        },
        'acessos': {
            'usuarios': '/user print detail',
            'grupos': '/user group print detail',
            'servicos': '/ip service print detail',
        },
        'logs': {
            'logs_recentes': '/log print tail=50'
        }
    }
}

# COMANDOS DE CONFIGURAÇÃO
CONFIG_COMMAND_BANK = {
    'v6': {
        "bridge": {
                "desc": "Criar Bridge",
                "categoria": "Interfaces",
                "cmd": "/interface bridge add name=\"{nome_bridge}\"",
                "validate_cmd": "/interface bridge print detail where name=\"{nome_bridge}\"",
                "revert_cmd": "/interface bridge remove [find name=\"{nome_bridge}\"]"
        },
        "bridge_port": {
                "desc": "Adicionar Porta na Bridge",
                "categoria": "Interfaces",
                "cmd": "/interface bridge port add bridge=\"{nome_bridge}\" interface=\"{interface}\"",
                "validate_cmd": "/interface bridge port print detail where bridge=\"{nome_bridge}\" interface=\"{interface}\"",
                "revert_cmd": "/interface bridge port remove [find bridge=\"{nome_bridge}\" interface=\"{interface}\"]"
        },
        "vlan": {
                "desc": "VLAN",
                "categoria": "Interfaces",
                "cmd": "/interface vlan add name=\"{nome_vlan}\" vlan-id=\"{vlan_id}\" interface=\"{interface}\"",
                "validate_cmd": "/interface vlan print detail where name=\"{nome_vlan}\"",
                "revert_cmd": "/interface vlan remove [find name=\"{nome_vlan}\"]"
        },
        "ip_interface": {
                "desc": "Addresses (IP)",
                "categoria": "IP",
                "cmd": "/ip address add address=\"{ip}/{mascara}\" interface=\"{interface}\"",
                "validate_cmd": "/ip address print detail where address=\"{ip}/{mascara}\"",
                "revert_cmd": "/ip address remove [find address=\"{ip}/{mascara}\" interface=\"{interface}\"]"
        },
        "rota_estatica": {
                "desc": "Rota Estática",
                "categoria": "IP",
                "cmd": "/ip route add dst-address=\"{destino}\" gateway=\"{gateway}\"",
                "validate_cmd": "/ip route print detail where dst-address=\"{destino}\" gateway=\"{gateway}\"",
                "revert_cmd": "/ip route remove [find dst-address=\"{destino}\" gateway=\"{gateway}\"]"
        },
        "rota_policy": {
                "desc": "Rota Policy Routing",
                "categoria": "IP",
                "cmd": "/ip route add dst-address=\"{destino}\" gateway=\"{gateway}\" routing-mark=\"{tabela}\"",
                "validate_cmd": "/ip route print detail where dst-address=\"{destino}\" routing-mark=\"{tabela}\"",
                "revert_cmd": "/ip route remove [find dst-address=\"{destino}\" routing-mark=\"{tabela}\"]"
        },
        "fw_filter": {
                "desc": "Firewall Filter",
                "categoria": "Firewall",
                "cmd": "/ip firewall filter add chain=\"{chain_filter}\" action=\"{action_filter}\" protocol=\"{protocol}\" src-address=\"{src_address}\" dst-address=\"{dst_address}\" src-port=\"{src_port}\" dst-port=\"{dst_port}\" in-interface=\"{in_interface}\" out-interface=\"{out_interface}\" comment=\"{comentario}\"",
                "validate_cmd": "/ip firewall filter print detail where chain=\"{chain_filter}\" action=\"{action_filter}\" comment=\"{comentario}\"",
                "revert_cmd": "/ip firewall filter remove [find comment=\"{comentario}\"]"
        },
        "fw_nat": {
                "desc": "Firewall NAT",
                "categoria": "Firewall",
                "cmd": "/ip firewall nat add chain=\"{chain_nat}\" action=\"{action_nat}\" protocol=\"{protocol}\" src-address=\"{src_address}\" dst-address=\"{dst_address}\" src-port=\"{src_port}\" dst-port=\"{dst_port}\" in-interface=\"{in_interface}\" out-interface=\"{out_interface}\" to-addresses=\"{to_addresses}\" to-ports=\"{to_ports}\" comment=\"{comentario}\"",
                "validate_cmd": "/ip firewall nat print detail where chain=\"{chain_nat}\" action=\"{action_nat}\" comment=\"{comentario}\"",
                "revert_cmd": "/ip firewall nat remove [find comment=\"{comentario}\"]"
        },
        "fw_mangle": {
                "desc": "Firewall Mangle",
                "categoria": "Firewall",
                "cmd": "/ip firewall mangle add chain=\"{chain_mangle}\" action=\"{action_mangle}\" protocol=\"{protocol}\" src-address=\"{src_address}\" dst-address=\"{dst_address}\" in-interface=\"{in_interface}\" out-interface=\"{out_interface}\" new-routing-mark=\"{new_routing_mark}\" new-connection-mark=\"{new_connection_mark}\" new-packet-mark=\"{new_packet_mark}\" passthrough=\"yes\" comment=\"{comentario}\"",
                "validate_cmd": "/ip firewall mangle print detail where chain=\"{chain_mangle}\" action=\"{action_mangle}\" comment=\"{comentario}\"",
                "revert_cmd": "/ip firewall mangle remove [find comment=\"{comentario}\"]"
        },
        "fw_raw": {
                "desc": "Firewall Raw",
                "categoria": "Firewall",
                "cmd": "/ip firewall raw add chain=\"{chain_raw}\" action=\"{action_raw}\" protocol=\"{protocol}\" src-address=\"{src_address}\" dst-address=\"{dst_address}\" src-port=\"{src_port}\" dst-port=\"{dst_port}\" in-interface=\"{in_interface}\" out-interface=\"{out_interface}\" comment=\"{comentario}\"",
                "validate_cmd": "/ip firewall raw print detail where chain=\"{chain_raw}\" action=\"{action_raw}\" comment=\"{comentario}\"",
                "revert_cmd": "/ip firewall raw remove [find comment=\"{comentario}\"]"
        },
        "dhcp_client": {
                "desc": "DHCP Client",
                "categoria": "IP",
                "cmd": "/ip dhcp-client add interface=\"{interface}\" disabled=no",
                "validate_cmd": "/ip dhcp-client print detail where interface=\"{interface}\"",
                "revert_cmd": "/ip dhcp-client remove [find interface=\"{interface}\"]"
        },
        "dhcp_server": {
                "desc": "DHCP Server Completo",
                "categoria": "IP",
                "cmd": "/ip pool add name=\"pool_{interface}\" ranges=\"{inicio_ip}-{fim_ip}\"; /ip dhcp-server add name=\"dhcp_{interface}\" interface=\"{interface}\" address-pool=\"pool_{interface}\" disabled=no; /ip dhcp-server network add address=\"{rede}/{mascara}\" gateway=\"{gateway}\" dns-server=\"{dns_server}\"",
                "validate_cmd": "/ip dhcp-server print detail where interface=\"{interface}\"",
                "revert_cmd": "/ip dhcp-server remove [find name=\"dhcp_{interface}\"]; /ip pool remove [find name=\"pool_{interface}\"]; /ip dhcp-server network remove [find address=\"{rede}/{mascara}\"]"
        },
        "pool": {
                "desc": "IP Pool",
                "categoria": "IP",
                "cmd": "/ip pool add name=\"{nome_pool}\" ranges=\"{inicio_ip}-{fim_ip}\"",
                "validate_cmd": "/ip pool print detail where name=\"{nome_pool}\"",
                "revert_cmd": "/ip pool remove [find name=\"{nome_pool}\"]"
        },
        "dns": {
                "desc": "Servidores DNS",
                "categoria": "IP",
                "cmd": "/ip dns set servers=\"{servidores}\"",
                "validate_cmd": "/ip dns print",
                "revert_cmd": "/ip dns set servers=\"\""
        },
        "pppoe_server": {
                "desc": "PPPoE Server",
                "categoria": "PPP",
                "cmd": "/interface pppoe-server server add service-name=\"{nome_servico}\" interface=\"{interface}\" default-profile=default disabled=no",
                "validate_cmd": "/interface pppoe-server server print detail where service-name=\"{nome_servico}\"",
                "revert_cmd": "/interface pppoe-server server remove [find service-name=\"{nome_servico}\"]"
        },
        "ppp_secret": {
                "desc": "PPP Secret (Usuário PPPoE)",
                "categoria": "PPP",
                "cmd": "/ppp secret add name=\"{usuario_ppp}\" password=\"{senha_ppp}\" service=pppoe profile=default",
                "validate_cmd": "/ppp secret print detail where name=\"{usuario_ppp}\"",
                "revert_cmd": "/ppp secret remove [find name=\"{usuario_ppp}\"]"
        },
        "hostname": {
                "desc": "Identity (Hostname)",
                "categoria": "System",
                "cmd": "/system identity set name=\"{nome}\"",
                "validate_cmd": "/system identity print",
                "revert_cmd": ""
        },
        "usuario": {
                "desc": "Users (Usuário)",
                "categoria": "System",
                "cmd": "/user add name=\"{nome_usuario}\" password=\"{senha_usuario}\" group=\"{grupo}\"",
                "validate_cmd": "/user print detail where name=\"{nome_usuario}\"",
                "revert_cmd": "/user remove [find name=\"{nome_usuario}\"]"
        },
        "bgp": {
                "desc": "BGP Básico",
                "categoria": "Routing",
                "cmd": "/routing bgp instance set default as=\"{asn}\" router-id=\"{router_id}\"",
                "validate_cmd": "/routing bgp instance print detail",
                "revert_cmd": ""
        },
        "ospf_instance": {
                "desc": "OSPF Instance",
                "categoria": "Routing",
                "cmd": "/routing ospf instance add name=\"{nome_instancia}\" router-id=\"{router_id}\"",
                "validate_cmd": "/routing ospf instance print detail where name=\"{nome_instancia}\"",
                "revert_cmd": "/routing ospf instance remove [find name=\"{nome_instancia}\"]"
        },
        "queue_simple": {
                "desc": "Controle de Banda (Simple Queue)",
                "categoria": "Queues",
                "cmd": "/queue simple add name=\"{nome_cliente}\" target=\"{ip_alvo}\" max-limit=\"{upload_limit}/{download_limit}\"",
                "validate_cmd": "/queue simple print detail where name=\"{nome_cliente}\"",
                "revert_cmd": "/queue simple remove [find name=\"{nome_cliente}\"]"
        }
    },
    'v7': {
        "bridge": {
                "desc": "Criar Bridge",
                "categoria": "Interfaces",
                "cmd": "/interface bridge add name=\"{nome_bridge}\"",
                "validate_cmd": "/interface bridge print detail where name=\"{nome_bridge}\"",
                "revert_cmd": "/interface bridge remove [find name=\"{nome_bridge}\"]"
        },
        "bridge_port": {
                "desc": "Adicionar Porta na Bridge",
                "categoria": "Interfaces",
                "cmd": "/interface bridge port add bridge=\"{nome_bridge}\" interface=\"{interface}\"",
                "validate_cmd": "/interface bridge port print detail where bridge=\"{nome_bridge}\" interface=\"{interface}\"",
                "revert_cmd": "/interface bridge port remove [find bridge=\"{nome_bridge}\" interface=\"{interface}\"]"
        },
        "vlan": {
                "desc": "VLAN",
                "categoria": "Interfaces",
                "cmd": "/interface vlan add name=\"{nome_vlan}\" vlan-id=\"{vlan_id}\" interface=\"{interface}\"",
                "validate_cmd": "/interface vlan print detail where name=\"{nome_vlan}\"",
                "revert_cmd": "/interface vlan remove [find name=\"{nome_vlan}\"]"
        },
        "ip_interface": {
                "desc": "Addresses (IP)",
                "categoria": "IP",
                "cmd": "/ip address add address=\"{ip}/{mascara}\" interface=\"{interface}\"",
                "validate_cmd": "/ip address print detail where address=\"{ip}/{mascara}\"",
                "revert_cmd": "/ip address remove [find address=\"{ip}/{mascara}\" interface=\"{interface}\"]"
        },
        "rota_estatica": {
                "desc": "Rota Estática",
                "categoria": "IP",
                "cmd": "/ip route add dst-address=\"{destino}\" gateway=\"{gateway}\"",
                "validate_cmd": "/ip route print detail where dst-address=\"{destino}\" gateway=\"{gateway}\"",
                "revert_cmd": "/ip route remove [find dst-address=\"{destino}\" gateway=\"{gateway}\"]"
        },
        "rota_policy": {
                "desc": "Rota Policy Routing",
                "categoria": "IP",
                "cmd": "/routing table add name=\"{tabela}\" fib; /ip route add dst-address=\"{destino}\" gateway=\"{gateway}\" routing-table=\"{tabela}\"",
                "validate_cmd": "/ip route print detail where dst-address=\"{destino}\" routing-table=\"{tabela}\"",
                "revert_cmd": "/ip route remove [find dst-address=\"{destino}\" routing-table=\"{tabela}\"]; /routing table remove [find name=\"{tabela}\"]"
        },
        "fw_filter": {
                "desc": "Firewall Filter",
                "categoria": "Firewall",
                "cmd": "/ip firewall filter add chain=\"{chain_filter}\" action=\"{action_filter}\" protocol=\"{protocol}\" src-address=\"{src_address}\" dst-address=\"{dst_address}\" src-port=\"{src_port}\" dst-port=\"{dst_port}\" in-interface=\"{in_interface}\" out-interface=\"{out_interface}\" comment=\"{comentario}\"",
                "validate_cmd": "/ip firewall filter print detail where chain=\"{chain_filter}\" action=\"{action_filter}\" comment=\"{comentario}\"",
                "revert_cmd": "/ip firewall filter remove [find comment=\"{comentario}\"]"
        },
        "fw_nat": {
                "desc": "Firewall NAT",
                "categoria": "Firewall",
                "cmd": "/ip firewall nat add chain=\"{chain_nat}\" action=\"{action_nat}\" protocol=\"{protocol}\" src-address=\"{src_address}\" dst-address=\"{dst_address}\" src-port=\"{src_port}\" dst-port=\"{dst_port}\" in-interface=\"{in_interface}\" out-interface=\"{out_interface}\" to-addresses=\"{to_addresses}\" to-ports=\"{to_ports}\" comment=\"{comentario}\"",
                "validate_cmd": "/ip firewall nat print detail where chain=\"{chain_nat}\" action=\"{action_nat}\" comment=\"{comentario}\"",
                "revert_cmd": "/ip firewall nat remove [find comment=\"{comentario}\"]"
        },
        "fw_mangle": {
                "desc": "Firewall Mangle",
                "categoria": "Firewall",
                "cmd": "/ip firewall mangle add chain=\"{chain_mangle}\" action=\"{action_mangle}\" protocol=\"{protocol}\" src-address=\"{src_address}\" dst-address=\"{dst_address}\" in-interface=\"{in_interface}\" out-interface=\"{out_interface}\" new-routing-mark=\"{new_routing_mark}\" new-connection-mark=\"{new_connection_mark}\" new-packet-mark=\"{new_packet_mark}\" passthrough=\"yes\" comment=\"{comentario}\"",
                "validate_cmd": "/ip firewall mangle print detail where chain=\"{chain_mangle}\" action=\"{action_mangle}\" comment=\"{comentario}\"",
                "revert_cmd": "/ip firewall mangle remove [find comment=\"{comentario}\"]"
        },
        "fw_raw": {
                "desc": "Firewall Raw",
                "categoria": "Firewall",
                "cmd": "/ip firewall raw add chain=\"{chain_raw}\" action=\"{action_raw}\" protocol=\"{protocol}\" src-address=\"{src_address}\" dst-address=\"{dst_address}\" src-port=\"{src_port}\" dst-port=\"{dst_port}\" in-interface=\"{in_interface}\" out-interface=\"{out_interface}\" comment=\"{comentario}\"",
                "validate_cmd": "/ip firewall raw print detail where chain=\"{chain_raw}\" action=\"{action_raw}\" comment=\"{comentario}\"",
                "revert_cmd": "/ip firewall raw remove [find comment=\"{comentario}\"]"
        },
        "dhcp_client": {
                "desc": "DHCP Client",
                "categoria": "IP",
                "cmd": "/ip dhcp-client add interface=\"{interface}\" disabled=no",
                "validate_cmd": "/ip dhcp-client print detail where interface=\"{interface}\"",
                "revert_cmd": "/ip dhcp-client remove [find interface=\"{interface}\"]"
        },
        "dhcp_server": {
                "desc": "DHCP Server Completo",
                "categoria": "IP",
                "cmd": "/ip pool add name=\"pool_{interface}\" ranges=\"{inicio_ip}-{fim_ip}\"; /ip dhcp-server add name=\"dhcp_{interface}\" interface=\"{interface}\" address-pool=\"pool_{interface}\" disabled=no; /ip dhcp-server network add address=\"{rede}/{mascara}\" gateway=\"{gateway}\" dns-server=\"{dns_server}\"",
                "validate_cmd": "/ip dhcp-server print detail where interface=\"{interface}\"",
                "revert_cmd": "/ip dhcp-server remove [find name=\"dhcp_{interface}\"]; /ip pool remove [find name=\"pool_{interface}\"]; /ip dhcp-server network remove [find address=\"{rede}/{mascara}\"]"
        },
        "pool": {
                "desc": "IP Pool",
                "categoria": "IP",
                "cmd": "/ip pool add name=\"{nome_pool}\" ranges=\"{inicio_ip}-{fim_ip}\"",
                "validate_cmd": "/ip pool print detail where name=\"{nome_pool}\"",
                "revert_cmd": "/ip pool remove [find name=\"{nome_pool}\"]"
        },
        "dns": {
                "desc": "Servidores DNS",
                "categoria": "IP",
                "cmd": "/ip dns set servers=\"{servidores}\"",
                "validate_cmd": "/ip dns print",
                "revert_cmd": "/ip dns set servers=\"\""
        },
        "pppoe_server": {
                "desc": "PPPoE Server",
                "categoria": "PPP",
                "cmd": "/interface pppoe-server server add service-name=\"{nome_servico}\" interface=\"{interface}\" default-profile=default disabled=no",
                "validate_cmd": "/interface pppoe-server server print detail where service-name=\"{nome_servico}\"",
                "revert_cmd": "/interface pppoe-server server remove [find service-name=\"{nome_servico}\"]"
        },
        "ppp_secret": {
                "desc": "PPP Secret (Usuário PPPoE)",
                "categoria": "PPP",
                "cmd": "/ppp secret add name=\"{usuario_ppp}\" password=\"{senha_ppp}\" service=pppoe profile=default",
                "validate_cmd": "/ppp secret print detail where name=\"{usuario_ppp}\"",
                "revert_cmd": "/ppp secret remove [find name=\"{usuario_ppp}\"]"
        },
        "hostname": {
                "desc": "Identity (Hostname)",
                "categoria": "System",
                "cmd": "/system identity set name=\"{nome}\"",
                "validate_cmd": "/system identity print",
                "revert_cmd": ""
        },
        "usuario": {
                "desc": "Users (Usuário)",
                "categoria": "System",
                "cmd": "/user add name=\"{nome_usuario}\" password=\"{senha_usuario}\" group=\"{grupo}\"",
                "validate_cmd": "/user print detail where name=\"{nome_usuario}\"",
                "revert_cmd": "/user remove [find name=\"{nome_usuario}\"]"
        },
        "bgp": {
                "desc": "BGP Básico",
                "categoria": "Routing",
                "cmd": "/routing bgp template set default as=\"{asn}\" router-id=\"{router_id}\"",
                "validate_cmd": "/routing bgp template print detail",
                "revert_cmd": ""
        },
        "ospf_instance": {
                "desc": "OSPF Instance",
                "categoria": "Routing",
                "cmd": "/routing ospf instance add name=\"{nome_instancia}\" router-id=\"{router_id}\" version=2",
                "validate_cmd": "/routing ospf instance print detail where name=\"{nome_instancia}\"",
                "revert_cmd": "/routing ospf instance remove [find name=\"{nome_instancia}\"]"
        },
        "queue_simple": {
                "desc": "Controle de Banda (Simple Queue)",
                "categoria": "Queues",
                "cmd": "/queue simple add name=\"{nome_cliente}\" target=\"{ip_alvo}\" max-limit=\"{upload_limit}/{download_limit}\"",
                "validate_cmd": "/queue simple print detail where name=\"{nome_cliente}\"",
                "revert_cmd": "/queue simple remove [find name=\"{nome_cliente}\"]"
        },
        "wireguard": {
                "desc": "WireGuard VPN",
                "categoria": "VPN",
                "cmd": "/interface wireguard add name=\"{nome_interface}\" listen-port=\"{listen_port}\"; /interface wireguard peers add interface=\"{nome_interface}\" public-key=\"{public_key}\" allowed-address=\"{allowed_ip}/{mascara}\"",
                "validate_cmd": "/interface wireguard print detail where name=\"{nome_interface}\"",
                "revert_cmd": "/interface wireguard remove [find name=\"{nome_interface}\"]"
        }
    }
}

# Dicionário de comandos para ferramentas de diagnóstico
TOOLS_COMMAND_BANK = {
    "ping": {
        "cmd": "/ping {alvo} count={count}"
    },
    "traceroute": {
        "cmd": "/tool traceroute address={alvo} count=1"
    },
    "mac-ping": {
        "cmd": "/tool mac-ping mac-address={alvo} count={count}"
    },
    "btest": {
        "cmd": "/tool bandwidth-test address={alvo} duration={duration}s direction=both protocol=udp"
    },
    "torch": {
        "cmd": "/tool torch interface={alvo} duration={duration}s"
    },
    "ip-scan": {
        "cmd": "/tool ip-scan interface={alvo} duration={duration}s"
    },
    "profile": {
        "cmd": "/tool profile duration={duration}s"
    }
}

def conectar_ssh(
    host: Optional[str],
    username: Optional[str],
    password: Optional[str],
    port: int = DEFAULT_SSH_PORT,
) -> Tuple[Optional["BaseConnection"], Optional[str]]:
    """Abre a sessão SSH no roteador.

    Retorna ``(conexão, None)`` em sucesso ou ``(None, mensagem)`` em falha. A
    mensagem é devolvida ao cliente web; por isso a senha nunca entra nela nem
    no log.
    """
    try:
        try:
            porta_ssh = int(port)
            if not 1 <= porta_ssh <= 65535:
                raise ValueError(porta_ssh)
        except (TypeError, ValueError):
            # Conversão isolada para não confundir ValueError do Netmiko com porta inválida.
            logger.warning("Porta SSH inválida informada para %s", host)
            return None, "Porta SSH inválida: informe um inteiro entre 1 e 65535."
        device = {
            'device_type': 'mikrotik_routeros',
            'host': host,
            'username': username,
            'password': password,
            'port': porta_ssh,
            'global_delay_factor': SSH_GLOBAL_DELAY_FACTOR,
        }
        conn = ConnectHandler(**device)
        return conn, None
    except NetmikoAuthenticationException:
        logger.warning("Falha de autenticação SSH em %s", host)
        return None, "Falha de autenticação"
    except NetmikoTimeoutException:
        logger.warning("Timeout ao conectar via SSH em %s", host)
        return None, "Timeout ao conectar"
    except Exception as e:
        logger.error("Erro ao conectar via SSH em %s: %s", host, e)
        return None, f"Erro: {str(e)}"

def detectar_versao(conn: "BaseConnection") -> Optional[str]:
    """Identifica a major do RouterOS ('v6' ou 'v7') a partir de ``/system resource print``.

    Retorna ``None`` se a versão não for 6 nem 7; as rotas tratam isso como erro
    porque os bancos de comandos só existem para essas duas versões.
    """
    saida = conn.send_command('/system resource print')
    match = re.search(r'version:\s*(6|7)\.', saida)
    if match:
        return f"v{match.group(1)}"
    return None

def parse_mikrotik_output(saida: str) -> List[Dict[str, str]]:
    """Converte saídas ``print detail`` (ex.: ``0 R name="ether1" mtu=1500``) em lista de dicionários.

    Linhas sem pares ``chave=valor`` e cabeçalhos ``Flags:``/``Columns:`` são ignorados.
    """
    linhas = saida.strip().split('\n')
    parsed_list = []
    
    pattern = re.compile(r'([\w\-]+)=(?:"([^"]*)"|(\S+))')
    
    for linha in linhas:
        linha = linha.strip()
        if not linha or linha.startswith('Flags:') or linha.startswith('Columns:'):
            continue
            
        matches = pattern.findall(linha)
        if matches:
            item = {}
            for match in matches:
                key = match[0]
                value = match[1] if match[1] else match[2]
                item[key] = value
            if item:
                parsed_list.append(item)
    return parsed_list

# ==========================================
# ROTAS DA API WEB
# ==========================================

@app.route('/')
def index():
    # Renderiza a interface principal
    return render_template('index.html')

@app.route('/api/test_connection', methods=['POST'])
def test_connection():
    data = request.json
    conn, erro = conectar_ssh(data.get('host'), data.get('username'), data.get('password'))
    if erro:
        return jsonify({"status": "error", "message": erro}), 400
    
    versao = detectar_versao(conn)
    conn.disconnect()
    
    if versao:
        return jsonify({"status": "success", "versao": versao, "message": f"Conectado com sucesso (RouterOS {versao})"})
    else:
        return jsonify({"status": "error", "message": "Conectado, mas falha ao identificar versão."}), 400

def analisar_cenario(
    chave: str,
    saida: str,
    versao: Optional[str],
    todos_resultados: Optional[Dict[str, str]] = None,
) -> List[str]:
    """Aplica heurísticas de boas práticas sobre a saída bruta de uma feature.

    ``todos_resultados`` permite cruzar features (ex.: usuário ``admin`` no grupo
    ``full`` com a política do grupo). ``versao`` não é usada hoje; é mantida
    para compatibilidade da assinatura. Retorna a lista de recomendações em texto.
    """
    melhorias = []
    
    if not saida or "Erro:" in saida:
        return ["Falha ao coletar dados, impossível analisar."]
        
    saida_lower = saida.lower()
        
    if chave == 'firewall_filter':
        if 'action=drop' not in saida_lower or 'invalid' not in saida_lower:
            melhorias.append("Recomendado adicionar regra para bloquear pacotes 'invalid' (action=drop chain=forward/input connection-state=invalid).")
        if 'dst-port=22' not in saida_lower and 'port=22' not in saida_lower:
            melhorias.append("Parece não haver restrição explícita de IPs para a porta SSH (22). Recomenda-se criar uma regra liberando apenas IPs de gerência ou alterar a porta padrão.")
            
    elif chave == 'bgp_peers' or chave == 'bgp_config':
        if 'in-filter' not in saida_lower and 'input.filter' not in saida_lower:
            melhorias.append("Sessões BGP detectadas sem filtros de entrada (in-filter).")
        if 'out-filter' not in saida_lower and 'output.filter' not in saida_lower:
            melhorias.append("Sessões BGP detectadas sem filtros de saída (out-filter). Alto risco de vazamento de rotas!")
        if 'established' not in saida_lower and chave == 'bgp_peers':
            melhorias.append("Existem sessões BGP configuradas que não estão no estado 'Established'.")

    elif chave == 'ppp_profiles':
        if 'only-one=yes' not in saida_lower:
            melhorias.append("Profiles PPP não estão forçando 'only-one=yes'. Clientes podem autenticar múltiplos túneis com o mesmo login.")
            
    elif chave == 'ospf_networks' or chave == 'ospf_interfaces':
        if 'authentication=none' in saida_lower or 'authentication' not in saida_lower:
            melhorias.append("OSPF sem autenticação. Recomendado configurar autenticação MD5 ou superior para evitar injeção de rotas maliciosas na rede.")
            
    elif chave == 'recursos':
        match = re.search(r'cpu-load:\s*(\d+)%', saida_lower)
        if match and int(match.group(1)) > 70:
            melhorias.append(f"Atenção: A carga da CPU está alta ({match.group(1)}%). Monitore para evitar travamentos.")
            
    elif chave == 'logs_recentes':
        if 'login failure' in saida_lower:
            melhorias.append("Tentativa de Força Bruta detectada (login failure). Recomendação: Habilite bloqueio automático via Firewall e mude a porta padrão do SSH/Winbox.")
        if 'link down' in saida_lower:
            melhorias.append("Oscilação física (link down) detectada nos logs. Verifique o cabeamento e a negociação de velocidade nas interfaces afetadas.")
        if 'ospf' in saida_lower and ('down' in saida_lower or 'state change' in saida_lower):
            melhorias.append("Queda ou instabilidade no OSPF detectada. Verifique divergência de MTU ou problemas na camada 2.")
        if 'failed' in saida_lower and 'login failure' not in saida_lower:
            melhorias.append("Anomalias gerais (failed) encontradas nos logs. Verifique a saída bruta.")
            
    elif chave == 'usuarios':
        admin_in_full = 'name="admin"' in saida_lower and 'group="full"' in saida_lower
        
        has_full_group_default = False
        if todos_resultados and 'grupos' in todos_resultados:
            grupos_saida = todos_resultados['grupos'].lower()
            if 'name="full"' in grupos_saida and 'policy=' in grupos_saida:
                has_full_group_default = True

        if admin_in_full and has_full_group_default:
            melhorias.append("CRÍTICO: É extremamente recomendado alterar o grupo padrão 'full' para permissões somente de leitura e criar um grupo diferente com todas as permissões. O usuário 'admin' deve estar associado a um grupo sem nenhuma permissão, e um novo usuário de administração deve ser criado.")
        elif admin_in_full:
            melhorias.append("Usuário padrão 'admin' está com grupo 'full'. Recomendado desativar o admin padrão, ou mudar seu nome, para evitar ataques de força bruta comuns.")
            
        if 'password=""' in saida_lower:
            melhorias.append("ATENÇÃO: Existem usuários sem senha configurada!")
            
    elif chave == 'grupos':
        admin_in_full = False
        if todos_resultados and 'usuarios' in todos_resultados:
            usr_saida = todos_resultados['usuarios'].lower()
            if 'name="admin"' in usr_saida and 'group="full"' in usr_saida:
                admin_in_full = True
                
        has_full_group_default = 'name="full"' in saida_lower and 'policy=' in saida_lower
        
        if admin_in_full and has_full_group_default:
            melhorias.append("CRÍTICO: É extremamente recomendado alterar o grupo padrão 'full' para permissões somente de leitura e criar um grupo diferente com todas as permissões. O usuário 'admin' deve estar associado a um grupo sem nenhuma permissão, e um novo usuário de administração deve ser criado.")

    elif chave == 'servicos':
        if 'name="telnet"' in saida_lower and 'disabled=yes' not in saida_lower:
            melhorias.append("O serviço TELNET está habilitado. Desative-o imediatamente, pois trafega dados e senhas em texto plano.")
        if 'name="ftp"' in saida_lower and 'disabled=yes' not in saida_lower:
            melhorias.append("O serviço FTP está habilitado. Se não for utilizado, desative-o para reduzir a superfície de ataque.")
        if 'name="www"' in saida_lower and 'disabled=yes' not in saida_lower:
            melhorias.append("O serviço WWW (HTTP) está habilitado. Dê preferência ao WWW-SSL (HTTPS) ou restrinja severamente os IPs de acesso (Available From).")
        if 'name="ssh"' in saida_lower and 'port=22 ' in saida_lower:
            melhorias.append("Serviço SSH operando na porta padrão (22). É uma boa prática alterar a porta para evitar robôs de varredura na internet.")
        if 'name="winbox"' in saida_lower and 'port=8291 ' in saida_lower:
            melhorias.append("Serviço Winbox operando na porta padrão (8291). É recomendado alterar a porta padrão de gerência.")
            
    return melhorias

@app.route('/api/interfaces_info', methods=['POST'])
def get_interfaces_info():
    data = request.json
    conn, erro = conectar_ssh(data.get('host'), data.get('username'), data.get('password'))
    if erro:
        return jsonify({"status": "error", "message": erro}), 400
        
    try:
        saida_iface = conn.send_command('/interface print detail')
        saida_ips = conn.send_command('/ip address print detail')
        
        ifaces_parsed = parse_mikrotik_output(saida_iface)
        ips_parsed = parse_mikrotik_output(saida_ips)
        
        interfaces = []
        for iface in ifaces_parsed:
            if 'name' in iface:
                nome = iface['name']
                # Verifica os IPs desta interface
                ips_iface = [ip['address'] for ip in ips_parsed if ip.get('interface') == nome and 'address' in ip]
                interfaces.append({
                    "name": nome,
                    "has_ip": len(ips_iface) > 0,
                    "ips": ips_iface
                })
                
        conn.disconnect()
        return jsonify({"status": "success", "interfaces": interfaces})
    except Exception as e:
        conn.disconnect()
        return jsonify({"status": "error", "message": str(e)}), 400

@app.route('/api/dashboard_metrics', methods=['POST'])
def get_dashboard_metrics():
    data = request.json
    conn, erro = conectar_ssh(data.get('host'), data.get('username'), data.get('password'))
    if erro:
        return jsonify({"status": "error", "message": erro}), 400
        
    try:
        saida_resource = conn.send_command('/system resource print')
        saida_users = conn.send_command('/user active print')
        
        # Parse resource output manually
        metrics = {}
        for line in saida_resource.split('\n'):
            if ':' in line:
                key, val = line.split(':', 1)
                metrics[key.strip()] = val.strip()
                
        # Cada sessão ativa no `/user active print` começa com o índice numérico (' 0 ', ' 1 '...);
        # contar só essas linhas ignora cabeçalhos e colunas.
        active_users_count = len([l for l in saida_users.split('\n') if re.match(r'^\s*\d+\s', l)])
        
        # We can also get active PPP connections if it's a concentrador
        saida_ppp = conn.send_command('/ppp active print count-only')
        active_ppp = saida_ppp.strip() if saida_ppp.strip().isdigit() else "0"
        
        # Detecção de Wireless
        saida_wireless = conn.send_command('/interface wireless print count-only')
        has_wireless = False
        if saida_wireless.strip().isdigit() and int(saida_wireless.strip()) > 0:
            has_wireless = True
        
        conn.disconnect()
        
        return jsonify({
            "status": "success",
            "metrics": {
                "uptime": metrics.get('uptime', 'N/A'),
                "cpu_load": metrics.get('cpu-load', '0%'),
                "total_memory": metrics.get('total-memory', 'N/A'),
                "free_memory": metrics.get('free-memory', 'N/A'),
                "version": metrics.get('version', 'N/A'),
                "board_name": metrics.get('board-name', 'MikroTik'),
                "active_users": active_users_count,
                "active_ppp": active_ppp,
                "has_wireless": has_wireless
            }
        })
    except Exception as e:
        conn.disconnect()
        return jsonify({"status": "error", "message": str(e)}), 400

@app.route('/api/audit', methods=['POST'])
def run_audit():
    data = request.json
    host = data.get('host')
    cenario = data.get('cenario', 'base') # ex: borda, concentrador, core
    
    conn, erro = conectar_ssh(host, data.get('username'), data.get('password'))
    if erro:
        return jsonify({"status": "error", "message": erro}), 400
        
    versao = detectar_versao(conn)
    if not versao:
        conn.disconnect()
        return jsonify({"status": "error", "message": "Não foi possível detectar a versão"}), 400
        
    comandos = AUDIT_COMMAND_BANK.get(versao, {})
    
    resultados = {}
    analises = {}
    resultados_parsed = {}
    
    # Executa apenas o cenário específico solicitado
    if cenario == 'completa':
        cenarios_para_rodar = list(comandos.keys())
    elif cenario in comandos:
        cenarios_para_rodar = [cenario]
    else:
        cenarios_para_rodar = ['base']
        
    for c in cenarios_para_rodar:
        for chave, cmd in comandos[c].items():
            try:
                saida = conn.send_command(cmd)
                resultados[chave] = saida
                resultados_parsed[chave] = parse_mikrotik_output(saida)
            except Exception as e:
                resultados[chave] = f"Erro: {str(e)}"
                resultados_parsed[chave] = []
                
    for c in cenarios_para_rodar:
        for chave in comandos[c].keys():
            if "Erro:" in resultados[chave]:
                analises[chave] = ["Erro ao executar comando."]
            else:
                analises[chave] = analisar_cenario(chave, resultados[chave], versao, resultados)
                
    conn.disconnect()
    return jsonify({
        "status": "success", 
        "versao": versao, 
        "resultados": resultados,
        "resultados_parsed": resultados_parsed,
        "analises": analises,
        "cenario_executado": cenario
    })

@app.route('/api/config_options', methods=['POST'])
def get_config_options():
    # Retorna os parâmetros necessários para uma configuração
    data = request.json
    versao = data.get('versao', 'v6')
    opcoes = CONFIG_COMMAND_BANK.get(versao, {})
    
    retorno = []
    for key, config in opcoes.items():
        desc = config.get('desc', '')
        template = config.get('cmd', '')
        params = re.findall(r'\{(.*?)\}', template)
        
        params_unicos = []
        for p in params:
            if p not in params_unicos:
                params_unicos.append(p)
                
        retorno.append({
            "id": key,
            "descricao": desc,
            "categoria": config.get('categoria', 'Outros'),
            "parametros": params_unicos,
            "has_revert": bool(config.get('revert_cmd'))
        })
        
    return jsonify({"status": "success", "opcoes": retorno})

@app.route('/api/config', methods=['POST'])
def run_config():
    data = request.json
    host = data.get('host')
    config_id = data.get('config_id')
    params_values = data.get('params', {})
    
    conn, erro = conectar_ssh(host, data.get('username'), data.get('password'))
    if erro:
        return jsonify({"status": "error", "message": erro}), 400
        
    versao = detectar_versao(conn)
    
    config_dict = CONFIG_COMMAND_BANK.get(versao, {}).get(config_id)
    if not config_dict:
        conn.disconnect()
        return jsonify({"status": "error", "message": "Configuração não encontrada para esta versão."}), 400
        
    template = config_dict.get('cmd', '')
    validate_template = config_dict.get('validate_cmd', '')
    revert_cmd = config_dict.get('revert_cmd', '')
    
    if config_id == 'usuario' and params_values.get('grupo') == '_novo_':
        nome_grupo = params_values.get('nome_grupo_novo', 'custom_group')
        perms = params_values.get('permissoes', [])
        
        policy_list = []
        if 'leitura' in perms: policy_list.extend(['read'])
        if 'escrita' in perms: policy_list.extend(['write', 'policy', 'test'])
        if 'winbox' in perms: policy_list.extend(['winbox', 'web'])
        if 'terminal' in perms: policy_list.extend(['ssh', 'telnet', 'local'])
        
        policy_str = ",".join(set(policy_list)) if policy_list else "read"
        
        template = f'/user group add name="{nome_grupo}" policy="{policy_str}"; /user add name="{{nome_usuario}}" password="{{senha_usuario}}" group="{nome_grupo}"'
        validate_template = '/user print detail where name="{nome_usuario}"'
        revert_cmd = f'/user remove [find name="{{nome_usuario}}"]; /user group remove [find name="{nome_grupo}"]'
        
    try:
        # Preencher qualquer valor vazio como string vazia no dicionário original antes do format
        # Isso evita KeyErrors se o frontend não enviar a chave inteira.
        for param_key in re.findall(r'\{(.*?)\}', template + validate_template + revert_cmd):
            if param_key not in params_values:
                params_values[param_key] = ""
                
        comando_final = template.format(**params_values)
        if validate_template:
            comando_validacao = validate_template.format(**params_values)
        else:
            comando_validacao = ''
            
        # Remover parâmetros vazios tipo key=""
        comando_final = re.sub(r'\b[a-zA-Z0-9_-]+=""\s*', '', comando_final)
        comando_validacao = re.sub(r'\b[a-zA-Z0-9_-]+=""\s*', '', comando_validacao)
        if revert_cmd:
            revert_cmd = re.sub(r'\b[a-zA-Z0-9_-]+=""\s*', '', revert_cmd)
            
    except KeyError as e:
        conn.disconnect()
        return jsonify({"status": "error", "message": f"Faltando parâmetro: {e}"}), 400
        
    try:
        saida = conn.send_command(comando_final)
        saida_validacao = ""
        is_valid = True
        
        if comando_validacao:
            saida_validacao = conn.send_command(comando_validacao)
            # Para o print do Mikrotik, se a regra foi adicionada, ele costuma retornar uma string não vazia.
            # Se for vazio, algo deu errado ou não adicionou.
            if not saida_validacao.strip() or 'syntax error' in saida_validacao.lower() or 'no such' in saida_validacao.lower():
                is_valid = False

        conn.disconnect()
        return jsonify({
            "status": "success", 
            "saida": saida, 
            "saida_validacao": saida_validacao, 
            "is_valid": is_valid,
            "has_revert": bool(revert_cmd),
            "revert_cmd_dynamic": revert_cmd if config_id == 'usuario' and params_values.get('grupo') == '_novo_' else None
        })
    except Exception as e:
        conn.disconnect()
        return jsonify({"status": "error", "message": str(e)}), 400

@app.route('/api/revert', methods=['POST'])
def run_revert():
    data = request.json
    host = data.get('host')
    config_id = data.get('config_id')
    params_values = data.get('params', {})
    
    conn, erro = conectar_ssh(host, data.get('username'), data.get('password'))
    if erro:
        return jsonify({"status": "error", "message": erro}), 400
        
    versao = detectar_versao(conn)
    config_dict = CONFIG_COMMAND_BANK.get(versao, {}).get(config_id)
    
    if not config_dict or not config_dict.get('revert_cmd'):
        if not data.get('revert_cmd_dynamic'):
            conn.disconnect()
            return jsonify({"status": "error", "message": "Reversão não disponível para esta configuração."}), 400
        
    try:
        if data.get('revert_cmd_dynamic'):
            revert_final = data.get('revert_cmd_dynamic').format(**params_values)
        else:
            revert_final = config_dict['revert_cmd'].format(**params_values)
    except KeyError as e:
        conn.disconnect()
        return jsonify({"status": "error", "message": f"Faltando parâmetro para reverter: {e}"}), 400
        
    try:
        conn.send_command(revert_final)
        conn.disconnect()
        return jsonify({"status": "success", "message": "Configuração revertida com sucesso."})
    except Exception as e:
        conn.disconnect()
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route('/api/ferramentas', methods=['POST'])
def run_ferramentas():
    data = request.json
    host = data.get('host')
    tool = data.get('tool')
    params_values = data.get('params', {})
    
    conn, erro = conectar_ssh(host, data.get('username'), data.get('password'))
    if erro:
        return jsonify({"status": "error", "message": erro}), 400
        
    tool_config = TOOLS_COMMAND_BANK.get(tool)
    if not tool_config:
        conn.disconnect()
        return jsonify({"status": "error", "message": "Ferramenta não suportada."}), 400
        
    # Preencher defaults
    if 'count' not in params_values:
        params_values['count'] = 4
    if 'duration' not in params_values:
        params_values['duration'] = 10
        
    try:
        comando_final = tool_config['cmd'].format(**params_values)
    except KeyError as e:
        conn.disconnect()
        return jsonify({"status": "error", "message": f"Faltando parâmetro: {e}"}), 400
        
    try:
        # Aumentar read_timeout para ferramentas que demoram
        timeout = max(int(params_values.get('duration', 10)) + TOOLS_READ_TIMEOUT_MARGIN, TOOLS_MIN_READ_TIMEOUT)
        saida = conn.send_command(comando_final, read_timeout=timeout)
        conn.disconnect()
        return jsonify({"status": "success", "saida": saida})
    except Exception as e:
        conn.disconnect()
        return jsonify({"status": "error", "message": str(e)}), 400

@app.route('/api/test_dns', methods=['POST'])
def test_dns():
    data = request.json
    host = data.get('host')
    
    conn, erro = conectar_ssh(host, data.get('username'), data.get('password'))
    if erro:
        return jsonify({"status": "error", "message": erro}), 400
        
    dns_list = [
        {"name": "Google", "ip": "8.8.8.8"},
        {"name": "Google Secundário", "ip": "8.8.4.4"},
        {"name": "Cloudflare", "ip": "1.1.1.1"},
        {"name": "Cloudflare Secundário", "ip": "1.0.0.1"},
        {"name": "Quad9", "ip": "9.9.9.9"},
        {"name": "OpenDNS", "ip": "208.67.222.222"},
        {"name": "GigaDNS (Brasil)", "ip": "181.213.132.2"},
        {"name": "GigaDNS Secundário", "ip": "181.213.132.3"}
    ]
    
    results = []
    
    try:
        for dns in dns_list:
            saida = conn.send_command(f'/ping address={dns["ip"]} count=2', read_timeout=10)
            
            # Buscar o avg-rtt=11ms
            match = re.search(r'avg-rtt=(\d+)ms', saida)
            if match:
                avg = int(match.group(1))
                dns["avg_ms"] = avg
                results.append(dns)
            else:
                # Se der timeout ou não responder
                dns["avg_ms"] = 9999
                results.append(dns)
                
        conn.disconnect()
        
        # Ordenar pelo mais rápido
        results.sort(key=lambda x: x["avg_ms"])
        
        return jsonify({"status": "success", "results": results})
        
    except Exception as e:
        conn.disconnect()
        return jsonify({"status": "error", "message": str(e)}), 400

@app.route('/api/wireless_analyze', methods=['POST'])
def wireless_analyze():
    data = request.json
    host = data.get('host')
    
    conn, erro = conectar_ssh(host, data.get('username'), data.get('password'))
    if erro:
        return jsonify({"status": "error", "message": erro}), 400
        
    try:
        saida = conn.send_command('/interface wireless print advanced')
        interfaces = re.split(r' \d+ [ R| S]* name=', saida)
        
        analises = []
        for iface_str in interfaces[1:]:
            lines = iface_str.splitlines()
            if not lines: continue
            name = lines[0].strip().strip('"')
            iface_texto = "\\n".join(lines).lower()
            
            issues = []
            if 'frequency=auto' in iface_texto:
                issues.append({"id": "freq_auto", "issue": "A frequência (canal) está em AUTO.", "sugestao": "Faça um Frequency Usage e fixe o canal menos poluído para maior estabilidade.", "fixable": False})
            
            if 'band=2ghz-b/g/n' in iface_texto or 'band=2ghz-b/g' in iface_texto:
                issues.append({"id": "legacy_rates", "issue": "Protocolos antigos (b/g) estão ativos.", "sugestao": "Desative o 802.11b para evitar que dispositivos antigos prendam o AirTime.", "fixable": True})
            
            if 'channel-width=20/40mhz' in iface_texto and '2ghz' in iface_texto:
                issues.append({"id": "width_40mhz_2g", "issue": "Largura de banda de 40MHz em 2.4GHz.", "sugestao": "Em ambientes urbanos, use sempre 20MHz no 2.4GHz para evitar sobreposição excessiva de canais.", "fixable": True})
                
            if 'wmm-support=disabled' in iface_texto:
                issues.append({"id": "wmm_disabled", "issue": "WMM (QoS Wireless) está desativado.", "sugestao": "Ative o WMM para melhorar a experiência em chamadas de voz e streaming de vídeo.", "fixable": True})
                
            if 'wps-mode=disabled' not in iface_texto:
                issues.append({"id": "wps_enabled", "issue": "O WPS pode estar ativado.", "sugestao": "Desative o WPS, pois é uma vulnerabilidade grave que permite invasões via força bruta.", "fixable": True})
                
            analises.append({
                "interface": name,
                "issues": issues
            })
            
        conn.disconnect()
        return jsonify({"status": "success", "analises": analises})
    except Exception as e:
        conn.disconnect()
        return jsonify({"status": "error", "message": str(e)}), 400

@app.route('/api/wireless_fix', methods=['POST'])
def wireless_fix():
    data = request.json
    host = data.get('host')
    iface = data.get('interface')
    issue_id = data.get('issue_id')
    
    conn, erro = conectar_ssh(host, data.get('username'), data.get('password'))
    if erro:
        return jsonify({"status": "error", "message": erro}), 400
        
    try:
        cmd = ""
        if issue_id == "legacy_rates":
            cmd = f'/interface wireless set [find name="{iface}"] band=2ghz-g/n'
        elif issue_id == "width_40mhz_2g":
            cmd = f'/interface wireless set [find name="{iface}"] channel-width=20mhz'
        elif issue_id == "wmm_disabled":
            cmd = f'/interface wireless set [find name="{iface}"] wmm-support=enabled'
        elif issue_id == "wps_enabled":
            cmd = f'/interface wireless set [find name="{iface}"] wps-mode=disabled'
            
        if cmd:
            conn.send_command(cmd)
            
        conn.disconnect()
        return jsonify({"status": "success"})
    except Exception as e:
        conn.disconnect()
        return jsonify({"status": "error", "message": str(e)}), 400

@app.route('/api/system_action', methods=['POST'])
def system_action():
    data = request.json
    action = data.get('action') # 'reboot' ou 'shutdown'
    
    conn, erro = conectar_ssh(data.get('host'), data.get('username'), data.get('password'))
    if erro:
        return jsonify({"status": "error", "message": erro}), 400
        
    try:
        if action == 'reboot':
            conn.send_command_timing('/system reboot')
            conn.send_command_timing('y')
        elif action == 'shutdown':
            conn.send_command_timing('/system shutdown')
            conn.send_command_timing('y')
        else:
            conn.disconnect()
            return jsonify({"status": "error", "message": "Ação inválida"}), 400
            
        conn.disconnect()
        return jsonify({"status": "success", "message": f"Comando de {action} enviado com sucesso!"})
    except Exception as e:
        # Erros de timeout (socket fechado pelo roteador após reboot) são normais
        if "socket" in str(e).lower() or "timeout" in str(e).lower() or "eof" in str(e).lower() or "connection closed" in str(e).lower():
             return jsonify({"status": "success", "message": f"Equipamento começou o {action} (conexão encerrada)."})
        
        try:
            conn.disconnect()
        except Exception:
            pass
        return jsonify({"status": "error", "message": str(e)}), 400


def _env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    """Lê um inteiro do ambiente; encerra com mensagem clara se for inválido."""
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise SystemExit(f"Variável {name}={raw!r} inválida: informe um inteiro entre {minimum} e {maximum}.")
    if not minimum <= value <= maximum:
        raise SystemExit(f"Variável {name}={raw!r} fora do intervalo permitido ({minimum}-{maximum}).")
    return value


def _env_bool(name: str, default: bool) -> bool:
    """Lê um booleano do ambiente (1/true/yes/on ou 0/false/no/off); encerra se for inválido."""
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    raise SystemExit(f"Variável {name}={raw!r} inválida: use true/false, 1/0, yes/no ou on/off.")


def main() -> None:
    """Sobe o servidor de desenvolvimento com host/porta/debug vindos do ambiente."""
    if load_dotenv is not None:
        # Não sobrescreve variáveis já exportadas no shell.
        load_dotenv()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    host = os.getenv("FLASK_HOST", "").strip() or DEFAULT_FLASK_HOST
    port = _env_int("FLASK_PORT", DEFAULT_FLASK_PORT, 1, 65535)
    debug = _env_bool("FLASK_DEBUG", DEFAULT_FLASK_DEBUG)

    if debug and host not in ("127.0.0.1", "localhost", "::1"):
        logger.warning(
            "FLASK_DEBUG ativo com FLASK_HOST=%s: o debugger do Werkzeug permite execução "
            "remota de código para quem alcançar a porta.", host,
        )

    app.run(host=host, port=port, debug=debug)


if __name__ == '__main__':
    main()
