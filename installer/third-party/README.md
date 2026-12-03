# `installer/third-party/` — dependências de terceiros do instalador

Esta pasta recebe artefatos **de terceiros**, que **não são versionados** no
repositório (ficam no `.gitignore`). O pipeline de release baixa o arquivo
oficial, confere o hash e só então compila o `setup.iss`.

## `wireguard.dll` — a única DLL de terceiro que vai junto

O desjanjador fala com o driver do WireGuard no Windows usando a API de embedding
oficial (o mesmo caminho do cliente oficial da WireGuard). A DLL precisa ser a
**oficial, x64, compilada a partir da fonte oficial**.

### Como obter (caminho oficial)

1. Página oficial de embedding: <https://www.wireguard.com/embedding/>
2. O que ela indica é: baixar o código do projeto `wireguard-windows`
   (<https://git.zx2c4.com/wireguard-windows/>) e compilar o alvo de DLL:

   ```powershell
   git clone https://git.zx2c4.com/wireguard-windows
   cd wireguard-windows
   .\build.bat
   ```

   O build produz `dist\wireguard.dll` (assinatura "WireGuard LLC"). **Use
   exatamente o artefato do build oficial** — não baixe DLL de espelho, fórum
   ou "site de DLLs".

3. Copie o arquivo para cá:

   ```powershell
   copy wireguard-windows\dist\wireguard.dll installer\third-party\wireguard.dll
   ```

4. Registre o SHA-256 no manifesto de release para que o pipeline verifique:

   ```powershell
   Get-FileHash installer\third-party\wireguard.dll -Algorithm SHA256
   ```

### No pipeline

```powershell
# baixa, verifica hash e deixa em installer\third-party\
gh release download --repo <org>/<mirror> --pattern wireguard.dll
if ((Get-FileHash .\wireguard.dll -Algorithm SHA256).Hash -ne $env:WIREGUARD_DLL_SHA256) {
    throw "wireguard.dll com hash inesperado"
}
```

## Licença — leia antes de redistribuir

O `wireguard-windows` é distribuído sob **MIT** para a maior parte do código, e
o projeto upstream publica a DLL sob a mesma licença do repositório
(`COPYING`, MIT), com a ressalva de que o driver assinado do kernel
(`wintun.dll`/driver WireGuard) é um componente separado.

Regras que o desjanjador segue (e você deve manter):

1. **Não remova** os avisos de copyright do arquivo.
2. Inclua a licença junto do binário: ponha o `COPYING` do wireguard-windows em
   `installer/licenses/wireguard-windows-MIT.txt` (o `setup.iss` copia
   `licenses\*` para `{app}\licenses`).
3. Se você compilar a DLL a partir de fonte modificada, ela passa a ser sua
   responsabilidade — e o usuário tem direito ao código-fonte correspondente
   (GPL) quando aplicável. **Recomendação do projeto: use a DLL sem
   modificações.**
4. A DLL **não é commitada**. O repositório só tem este README.

## Resumo do que precisa existir para o `setup.iss` compilar

```
installer/
├── setup.iss
├── third-party/
│   └── wireguard.dll          <- baixado/compilado, NÃO versionado
├── licenses/
│   ├── fio-MIT.txt            <- licença do próprio desjanjador
│   └── wireguard-windows-MIT.txt
└── resources/
    └── desjanjador.ico                <- opcional
```

Se `wireguard.dll` não existir na hora de instalar, o instalador **avisa** (via
`[Code]`, custom message `WireGuardDllMissing`) e o app abre em modo degradado
sem túnel: é de propósito, para não falhar silenciosamente.
