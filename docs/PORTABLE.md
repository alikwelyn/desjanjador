# desjanjador portátil

Baixe `desjanjador.exe` e abra o arquivo. Na primeira vez, a caixa **Ativar desjanjador** pede o **Código de invite**. Cole a linha inteira começando com `DJ2-` e clique em **Ativar**. Autorize o preparo no Windows se for solicitado. Use **INICIAR** na tela que abre após a ativação. **Cancelar** ou três códigos inválidos encerram o aplicativo.

O botão **Diagnóstico** abre a verificação de preparo e da conexão. **Salvar relatório** cria um arquivo local e abre a pasta para você decidir se quer compartilhá-lo.

O download contém a interface, o serviço, a DLL oficial e as respectivas licenças. O Windows extrai os componentes em `Program Files\desjanjador-portable` e registra o serviço para recuperar a rede em caso de falha. O driver é ativado na primeira conexão. A ativação usa a versão de cURL incluída nas instalações atualizadas do Windows, com suporte a CA personalizada.

Para atualizar do portátil 1.2.0, desconecte e feche a interface antiga antes de abrir o novo executável. Para migrar de uma versão instalada pelo instalador tradicional, desinstale o serviço anterior.

## Códigos e vagas

Cada computador precisa copiar uma linha inteira começando com `DJ2-` na primeira ativação. O serviço gera uma chave WireGuard no próprio Windows, guarda-a pelo DPAPI e envia somente a chave pública à VPS por TLS. A VPS vincula o código à primeira chave pública aceita. Uma nova tentativa com a mesma chave pode recuperar uma ativação interrompida. A conexão diária usa a credencial já guardada.

A VPS aceita dez vagas, com uma chave pública por vaga. Reinstalar o Windows ou apagar o cofre pode exigir que o administrador reassocie a vaga. Códigos antigos `DJ1.` precisam ser substituídos por convites `DJ2-`. Envie cada convite individualmente por um canal privado.

A configuração inicial roteia seletivamente `1.0.0.1/32` pelo túnel. Os demais destinos continuam diretos.

Para operar a emissão, consulte [o serviço de ativação](../server/enrollment/README.md).

## Compilar

Com o toolchain Rust para Windows x64 e os arquivos oficiais obtidos com `scripts/fetch-wireguard.ps1`, execute `scripts/package-portable.ps1`. O artefato fica em `dist/stage/portable/desjanjador.exe`. O argumento `--licenses` exibe as licenças incorporadas.
