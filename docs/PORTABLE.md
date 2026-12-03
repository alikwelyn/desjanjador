# desjanjador portátil

Baixe `desjanjador.exe` e abra o arquivo. Na primeira execução, autorize o Windows a preparar o serviço e o WireGuardNT. Copie o código individual, confirme a ativação e clique em **Conectar**. Se fechar a ativação antes de concluir, use **Ativar com código…** no menu da bandeja.

O download contém a interface, o serviço, a DLL oficial e as respectivas licenças. O Windows extrai os componentes em `Program Files\desjanjador-portable` e registra o serviço para recuperar a rede em caso de falha. O driver é ativado na primeira conexão. As configurações e o cofre DPAPI são gerenciados pelo serviço. Para uma máquina com o serviço de outra versão, desinstale o serviço anterior antes de abrir o portátil.

## Emitir um código

Crie um peer individual no servidor e confirme que o perfil WireGuard correspondente já está autorizado. Gere o código em uma pasta privada usando PowerShell 7.

```powershell
.\scripts\new-activation-code.ps1 -Profile 'C:\Privado\PC.conf' -Id 'pc' -Route '1.0.0.1/32' -Out 'C:\Privado\pc.codigo'
```

A ativação usa roteamento seletivo. Indique os destinos IPv4 cobertos pelos `AllowedIPs` do perfil que devem passar pelo túnel. Os demais destinos continuam diretos.

O código é a credencial daquele peer em formato copiável. Entregue-o por um canal privado e limpe a área de transferência após usar. Ele permanece reutilizável até a revogação do peer no servidor. Emita um código por dispositivo.

## Compilar

Com o toolchain Rust para Windows x64 e os arquivos oficiais obtidos com `scripts/fetch-wireguard.ps1`, execute `scripts/package-portable.ps1`. O artefato fica em `dist/stage/portable/desjanjador.exe`. O argumento `--licenses` exibe as licenças incorporadas.

