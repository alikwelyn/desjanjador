#!/usr/bin/env python3
"""Gera o guia de teste do desjanjador em DOCX (e o PDF via office_convert).

Uso:
  python scripts/make_guide.py <saida.docx>

O documento é montado com python-docx e usa os screenshots reais gerados pelo
próprio binário (docs/screenshots). Nada de conteúdo inventado: comandos e
resultados esperados vêm do que foi executado na PoC.
"""

from __future__ import annotations

import sys
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parent.parent
SHOTS = ROOT / "docs" / "screenshots"

VERDE = RGBColor(0x1F, 0x7A, 0x3D)
AZUL = RGBColor(0x1B, 0x4F, 0x8A)
CINZA = RGBColor(0x55, 0x5F, 0x6B)
PRETO = RGBColor(0x14, 0x18, 0x1E)


def shade(cell_or_par, hex_fill: str) -> None:
    """Aplica sombreamento de fundo em parágrafo ou célula."""
    el = cell_or_par._element
    pr = el.get_or_add_pPr() if hasattr(el, "get_or_add_pPr") else el.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_fill)
    pr.append(shd)


def code_block(doc: Document, text: str) -> None:
    for line in text.strip("\n").split("\n"):
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.left_indent = Cm(0.4)
        run = p.add_run(line if line else " ")
        run.font.name = "Consolas"
        run.font.size = Pt(8.5)
        run.font.color.rgb = RGBColor(0x0A, 0x2A, 0x12)
        shade(p, "EEF3EE")
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def bullet(doc: Document, text: str, bold_prefix: str | None = None) -> None:
    p = doc.add_paragraph(style="List Bullet")
    if bold_prefix:
        r = p.add_run(bold_prefix)
        r.bold = True
    p.add_run(text)


def note(doc: Document, text: str) -> None:
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Cm(0.3)
    r = p.add_run("Nota: ")
    r.bold = True
    r.font.color.rgb = AZUL
    p.add_run(text)
    shade(p, "F2F5FA")


def table(doc: Document, headers: list[str], rows: list[list[str]], widths_cm: list[float] | None = None) -> None:
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Light Grid Accent 1"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    hdr = t.rows[0].cells
    for i, h in enumerate(headers):
        hdr[i].text = ""
        p = hdr[i].paragraphs[0]
        run = p.add_run(h)
        run.bold = True
        run.font.size = Pt(9)
    for row in rows:
        cells = t.add_row().cells
        for i, value in enumerate(row):
            cells[i].text = ""
            p = cells[i].paragraphs[0]
            run = p.add_run(value)
            run.font.size = Pt(9)
    if widths_cm:
        for row in t.rows:
            for i, w in enumerate(widths_cm):
                row.cells[i].width = Cm(w)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def picture(doc: Document, name: str, caption: str, width_cm: float = 13.5) -> None:
    path = SHOTS / name
    if not path.exists():
        return
    doc.add_picture(str(path), width=Cm(width_cm))
    doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    cap = doc.add_paragraph()
    cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = cap.add_run(caption)
    run.italic = True
    run.font.size = Pt(8.5)
    run.font.color.rgb = CINZA


def add_page_number_footer(section, label: str) -> None:
    footer = section.footer
    p = footer.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run(f"{label} · página ")
    run.font.size = Pt(8)
    run.font.color.rgb = CINZA
    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = "PAGE"
    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")
    r = p.add_run()
    r._r.append(fld_begin)
    r._r.append(instr)
    r._r.append(fld_end)
    r.font.size = Pt(8)
    r.font.color.rgb = CINZA


def build(out: Path) -> None:
    doc = Document()

    # --- estilos base e página A4 -------------------------------------------
    sec = doc.sections[0]
    sec.page_width, sec.page_height = Cm(21.0), Cm(29.7)
    for side in ("top_margin", "bottom_margin"):
        setattr(sec, side, Cm(2.0))
    sec.left_margin = Cm(2.2)
    sec.right_margin = Cm(2.2)
    add_page_number_footer(sec, "desjanjador 0.2.0 · guia de teste")

    normal = doc.styles["Normal"]
    normal.font.name = "Segoe UI"
    normal.font.size = Pt(10)
    normal.font.color.rgb = PRETO
    normal.paragraph_format.space_after = Pt(6)
    normal.paragraph_format.line_spacing = 1.12

    for name, size, color in (("Heading 1", 16, AZUL), ("Heading 2", 12.5, VERDE), ("Title", 30, PRETO)):
        st = doc.styles[name]
        st.font.name = "Segoe UI"
        st.font.size = Pt(size)
        st.font.color.rgb = color
        st.font.bold = True

    # --- capa ---------------------------------------------------------------
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(90)
    r = p.add_run("desjanjador.")
    r.font.name = "Segoe UI"
    r.font.size = Pt(44)
    r.font.bold = True
    r.font.color.rgb = PRETO

    p = doc.add_paragraph()
    r = p.add_run("Private Network Relay — guia de teste")
    r.font.size = Pt(15)
    r.font.color.rgb = CINZA

    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(24)
    r = p.add_run("Versão 1.1.1 (beta) · Windows 10/11 x64 · servidor Linux próprio via WireGuard")
    r.font.size = Pt(11)
    r.font.color.rgb = AZUL
    r.bold = True

    table(
        doc,
        ["Item", "Valor"],
        [
            ["Repositório", "https://github.com/alikwelyn/desjanjador"],
            ["Release desta versão", "https://github.com/alikwelyn/desjanjador/releases/tag/v1.1.1"],
            ["Instalador (autocontido)", "Desjanjador-Setup-x64.exe (~3,5 MB, já inclui a wireguard.dll)"],
            ["Pacote portátil", "desjanjador-1.0.0-x64.zip (~4,0 MB, mesmo conteúdo do instalador)"],
            ["Testes automatizados", "389 testes, 0 falhas (cargo test --workspace)"],
        ],
        [4.2, 12.4],
    )

    note(
        doc,
        "este documento descreve como testar o que já está compilado e publicado. "
        "O instalador é autocontido: já traz os executáveis e a wireguard.dll oficial, que "
        "instala o driver na primeira conexão. Não há promessa de latência baixa: o RTT final "
        "depende da rota física até o seu servidor. O desjanjador é um utilitário de rede para "
        "conexões autorizadas no seu próprio bare metal.",
    )

    doc.add_page_break()

    # --- 1. resposta rápida -------------------------------------------------
    doc.add_heading("1. Já está compilado? Sim — e onde pegar", level=1)
    doc.add_paragraph(
        "A versão 1.1.1 (beta) foi construída pelo pipeline (MSVC no GitHub Actions) e publicada como "
        "release. Cada tag gera: o instalador, o pacote portátil, o manifesto de atualização e "
        "o registro da release. Nada precisa ser compilado para testar."
    )
    table(
        doc,
        ["O que baixar", "Para quê"],
        [
            ["Desjanjador-Setup-x64.exe", "Uso normal: instala o app + serviço e registra o serviço no Windows."],
            ["desjanjador-server (Linux)", "Compilado no próprio servidor por server/provisioning/install-server.sh."],
            ["manifest.json", "Manifesto de atualização que o app consulta (fica no main do repositório)."],
        ],
        [6.0, 10.6],
    )
    doc.add_paragraph(
        "Para compilar do zero (opcional): Rust estável + Visual Studio Build Tools e "
        "cargo build --release --workspace. O guia não depende disso."
    )

    # --- 2. teste sem instalar ---------------------------------------------
    doc.add_heading("2. Teste 1 — sem instalar nada (modo simulado)", level=1)
    doc.add_paragraph(
        "O modo simulado usa um motor falso (MockEngine) e política nula: exercita todo o "
        "ciclo do serviço, o IPC, a máquina de estados e a UI sem tocar na tabela de rotas."
    )
    code_block(
        doc,
        r"""
# (o ZIP portátil não é distribuído; use o instalador)
cd "C:\Program Files\desjanjador"
$env:DESJANJADOR_DATA_DIR = Join-Path $env:TEMP "desjanjador-teste"

# 1) ciclo completo do serviço pelo named pipe real (motor simulado)
.\desjanjador-service.exe --selftest --engine mock --dry-run

# 2) desenha a tela num BMP, sem abrir janela (inspeção visual)
.\desjanjador.exe --render-preview preview.bmp --preview-state connected

# 3) relatório de diagnóstico para o webhook do projeto
.\desjanjador.exe --report "teste de instalacao"

# 4) identidade da build
.\desjanjador.exe --version
""",
    )
    table(
        doc,
        ["Comando", "Resultado esperado"],
        [
            ["--selftest", 'JSON {"selftest":"pass",...} com 13 passos, exit code 0, ~50 ms'],
            ["--render-preview", "preview.bmp 640×440 (1.126.454 bytes) criado"],
            ["--report", '"relatório enviado: N bytes (HTTP 204)"'],
            ["--version", "desjanjador 0.2.0"],
        ],
        [4.2, 12.4],
    )
    picture(doc, "ui-disconnected.png", "Tela única no estado Desconectado (render do próprio binário).")

    # --- 3. instalador ------------------------------------------------------
    doc.add_page_break()
    doc.add_heading("3. Teste 2 — instalação completa (com administrador)", level=1)
    code_block(
        doc,
        r"""
# execute como administrador
.\Desjanjador-Setup-x64.exe

# conferências depois de instalar
Get-Service DesjanjadorService
sc.exe query DesjanjadorService
Test-Path "$env:ProgramData\desjanjador\config.toml"
Get-ChildItem "C:\Program Files\desjanjador"
""",
    )
    table(
        doc,
        ["Onde", "O que fica"],
        [
            [r"C:\Program Files\desjanjador", "desjanjador.exe, desjanjador-service.exe, docs, licenças"],
            [r"%ProgramData%\desjanjador", "config.toml, secrets.dat (DPAPI), state.toml, logs\\audit.jsonl"],
            [r"%LOCALAPPDATA%\desjanjador", "cache de atualização e fila de telemetria"],
        ],
        [5.0, 11.6],
    )
    doc.add_paragraph("Fluxo de uso:", style="Heading 2")
    for i, text in enumerate(
        [
            "Abra o desjanjador pelo menu Iniciar (ícone na bandeja com 3 estados).",
            "Menu da bandeja → Importar perfil… e selecione o .conf individual gerado pelo servidor.",
            "Clique em Conectar. Sem a wireguard.dll o app mostra “modo simulado”; com a DLL e o driver, o túnel é real.",
            "Feche a janela: a UI vai para a bandeja e o serviço continua conectado.",
        ],
        start=1,
    ):
        p = doc.add_paragraph(f"{i}. {text}")
        p.paragraph_format.left_indent = Cm(0.4)
    picture(doc, "ui-real-connected.png", "Janela real com serviço conectado (perfil importado por IPC).", 13.0)

    # --- 4. atualização obrigatória ----------------------------------------
    doc.add_heading("4. Teste 3 — atualização obrigatória (bloqueio de uso)", level=1)
    doc.add_paragraph(
        "O manifesto publicado é a fonte da verdade. Se a versão exigida for maior que a "
        "instalada, o app bloqueia o Conectar e o serviço recusa Connect com update_required."
    )
    doc.add_paragraph("Como testar sem esperar uma release nova:", style="Heading 2")
    code_block(
        doc,
        r"""
$dir = Join-Path $env:TEMP "desjanjador-gate"
New-Item -ItemType Directory -Force -Path $dir | Out-Null

# manifesto local exigindo uma versão futura
@'
{ "schema": 1, "product": "desjanjador", "version": "99.0.0",
  "min_supported": "99.0.0", "channel": "stable",
  "notes": "teste de bloqueio",
  "assets": [ { "name": "Desjanjador-Setup-x64.exe",
                "url": "https://github.com/alikwelyn/desjanjador/releases/download/v0.2.0/Desjanjador-Setup-x64.exe",
                "sha256": "", "size": 3297868, "kind": "installer" } ] }
'@ | Set-Content "$dir\manifest.json"

@"
schema = 1
[update]
manifest_url = "file:///$($dir.Replace('\','/'))/manifest.json"
enforcement = "hard"
[telemetry]
enabled = false
"@ | Set-Content "$dir\config.toml"

$env:DESJANJADOR_DATA_DIR = $dir
.\desjanjador.exe
""",
    )
    doc.add_paragraph(
        "Esperado: faixa âmbar “Atualização obrigatória v99.0.0”, subtítulo “Instalação a "
        "versão mais recente para conectar”, botão principal vira “Atualizar agora” e o "
        "Conectar fica indisponível. O serviço, por sua vez, responde erro update_required "
        "a qualquer tentativa de Connect."
    )
    picture(doc, "ui-update.png", "Bloqueio de uso até atualizar (estado real, manifesto local).")
    picture(
        doc,
        "ui-gate-010-bloqueada.png",
        "Cliente 0.1.0 REAL (baixado do release v0.1.0) bloqueado pelo manifesto 0.2.0 publicado.",
        12.5,
    )

    # --- 5. servidor -------------------------------------------------------
    doc.add_page_break()
    doc.add_heading("5. Teste 4 — servidor no bare metal Linux", level=1)
    code_block(
        doc,
        r"""
# no servidor (Debian/Ubuntu), como root
sudo ./server/provisioning/install-server.sh

# provisionamento (binário Linux compilado do crate fio-server-cli)
./desjanjador-server init --dir /etc/desjanjador --endpoint SEU_IP_PUBLICO:51820
./desjanjador-server peer add --dir /etc/desjanjador --name "Amigo-01" --out Amigo-01.conf
./desjanjador-server render --dir /etc/desjanjador

# aplicar
sudo cp /etc/desjanjador/wg0.conf /etc/wireguard/wg0.conf
sudo wg-quick up wg0
sudo nft -f /etc/desjanjador/nftables.conf
sudo systemctl status desjanjador-wg.service
""",
    )
    note(
        doc,
        "no Windows dá para exercitar o CLI sem servidor: .\\desjanjador-server.exe init --dir .\\srv "
        "--endpoint 203.0.113.10:51820, depois peer add, render e check. Isso gera wg0.conf, "
        "nftables.conf e peers.nft em disco — é o teste de provisionamento.",
    )
    table(
        doc,
        ["Comando", "Para quê"],
        [
            ["peer add", "cria par de chaves exclusivo e devolve o .conf do amigo"],
            ["peer revoke", "marca revogado (o render passa a excluir) e interrompe o acesso"],
            ["render", "gera wg0.conf + nftables.conf a partir de server.toml + peers.json"],
            ["check", "valida chaves, IPs duplicados, endpoint e permissões"],
            ["health", "diagnóstico do host (wg, systemd, porta, forward)"],
        ],
        [3.6, 13.0],
    )

    # --- 6. wireguard.dll --------------------------------------------------
    doc.add_heading("6. Teste 5 — transporte real (wireguard.dll + driver)", level=1)
    doc.add_paragraph(
        "A wireguard.dll oficial (WireGuardNT 1.1, amd64) já vem embutida no instalador e no zip, "
        "com a licença em licenses/WireGuardNT-LICENSE.txt — não é preciso baixar nada. O script "
        "abaixo serve para auditar a integridade ou atualizar a DLL de um pacote local:"
    )
    code_block(
        doc,
        r"""
.\scripts\fetch-wireguard.ps1 -VerifyOnly   # confere hash/arquitetura/exportações

# opcional: fixar o hash no config.toml (a DLL já fica ao lado do .exe)
[engine]
kind = "wireguard"
dll_path = "wireguard.dll"
dll_sha256 = "b1b85e072c45d81358be29d94c599dc76652f912be8c0f0a41e2d5d89a6461d3"

# serviço com o motor real (precisa de administrador + driver WireGuardNT)
sc.exe stop DesjanjadorService
desjanjador-service.exe --console --engine wireguard
""",
    )
    note(
        doc,
        "o carregamento é por caminho absoluto com verificação de SHA-256; se o hash não bater, "
        "o motor real não sobe (não existe downgrade silencioso para simulado).",
    )

    # --- 7. aceite ---------------------------------------------------------
    doc.add_heading("7. Checklist de aceite", level=1)
    table(
        doc,
        ["Cenário", "Resultado esperado", "Como verificar"],
        [
            ["Selftest do serviço", "13 passos, exit 0", "--selftest (seção 2)"],
            ["Serviço instalado", "DesjanjadorService = Running", "Get-Service"],
            ["App abre e fecha", "vai para a bandeja, serviço segue vivo", "fechar a janela e ver o ícone"],
            ["Importar perfil", "ACEITO, segredo no cofre DPAPI", "GetConfig / arquivo secrets.dat"],
            ["Conectar/desconectar", "Connected → Disconnected, rede restaurada", "tela + audit.jsonl"],
            ["Atualização obrigatória", "Conectar bloqueado até atualizar", "seção 4"],
            ["Manifesto publicado", "SHA-256 do instalador confere", "compare Get-FileHash com manifest.json"],
            ["Revogação no servidor", "peer sai do render e perde acesso", "peer revoke + render"],
            ["Desinstalar", "remove serviço e pastas do desjanjador", "Painel de Controle"],
        ],
        [5.0, 6.6, 5.0],
    )

    # --- 8. problemas comuns ----------------------------------------------
    doc.add_heading("8. Se algo não funcionar", level=1)
    table(
        doc,
        ["Sintoma", "Causa provável", "Ação"],
        [
            ["“Serviço do desjanjador não está rodando”", "serviço parado ou pipe ocupado", "Get-Service DesjanjadorService; ver logs em %ProgramData%\\desjanjador\\logs"],
            ["Conectar retorna update_required", "manifesto exige versão maior", "instalar a versão indicada (seção 4)"],
            ["App em “modo simulado”", "sem wireguard.dll/driver", "seção 6"],
            ["Rota não aplicada", "regra por aplicativo (WFP) não suportada", "usar routing.mode = full-tunnel ou regras cidr"],
            ["RTT alto", "rota física até o servidor", "iperf3/mtr; o app mede até o servidor, não até o Discord"],
            ["Instalador bloqueado pelo SmartScreen", "sem assinatura Authenticode", "assinar com certificado (pendência conhecida)"],
        ],
        [5.0, 4.6, 7.0],
    )

    # --- 9. telemetria e segurança ----------------------------------------
    doc.add_heading("9. Telemetria: o que é enviado (e como desligar)", level=1)
    doc.add_paragraph(
        "Não existe telemetria de terceiros. O desjanjador envia relatórios sanitizados para o "
        "webhook do próprio dono do projeto, em três situações:"
    )
    for text in (
        "diagnóstico manual (botão “Enviar relatório” ou --report);",
        "erro automático: falha de conexão, rollback incompleto, reconexão esgotada;",
        "falha de atualização (download/verificação do instalador).",
    ):
        bullet(doc, text)
    doc.add_paragraph(
        "Cada relatório traz versão/commit, estado, engine, servidor/RTT, rotas, última "
        "verificação de atualização, dados da máquina (SO, build, CPU, RAM, memória do processo) "
        "e as últimas linhas de log. Chaves privadas, tokens e webhooks nunca são enviados — "
        "há teste automatizado garantindo isso."
    )
    code_block(
        doc,
        r"""
# desligar tudo
[telemetry]
enabled = false

# ou desligar só o envio automático de erro / atualização
send_on_error = false
send_on_update = false
""",
    )
    note(
        doc,
        "o envio automático tem limite de 1 relatório a cada 5 minutos e, sem rede, o relatório "
        "fica numa fila local (%LOCALAPPDATA%\\desjanjador\\telemetry-queue.jsonl) para reenvio.",
    )

    doc.add_heading("10. Segurança em uma página", level=1)
    for text in (
        "chave privada protegida por DPAPI + ACL restrita e zerada da memória (zeroize);",
        "Named Pipe com DACL explícita, sem acesso de rede, e SID do cliente verificado;",
        "wireguard.dll carregada por caminho absoluto com SHA-256 antes de qualquer chamada;",
        "rollback de rotas com snapshot persistido antes de aplicar (rede nunca fica “meio aplicada”);",
        "atualização verificada por SHA-256 contra o manifesto (assinatura Authenticode é pendência);",
        "CI com cargo-audit, cargo-deny e varredura de segredos; nenhuma criptografia própria.",
    ):
        bullet(doc, text)

    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(18)
    r = p.add_run(
        "Escopo: utilitário de rede para conexões autorizadas no servidor do próprio dono. "
        "Não modifica clientes de terceiros e não garante reativação de funcionalidades "
        "restritas por decisões de plataformas."
    )
    r.italic = True
    r.font.size = Pt(9)
    r.font.color.rgb = CINZA

    out.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(out))
    print(f"docx gerado: {out}")


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "docs" / "desjanjador-guia-de-teste.docx"
    build(target)
