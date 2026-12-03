# `installer/resources/` — recursos do instalador

Pasta de arquivos **opcionais** consumidos por `installer/setup.iss`. Nada aqui é
compilado no app: são recursos do instalador (ícone, imagens do assistente,
textos).

## O que pode ficar aqui

| arquivo | usa em | observação |
|---|---|---|
| `desjanjador.ico` | `[Setup] SetupIconFile` + atalhos | **opcional**: o `.iss` checa `#if FileExists` e usa o ícone padrão do Inno se não existir. Formato `.ico` com 16/32/48/256 px |
| `wizard-image.bmp` | `[Setup] WizardImageFile` | opcional, 164×314 px (recurso do Inno 6 moderno) |
| `wizard-small.bmp` | `[Setup] WizardSmallImageFile` | opcional, 55×55 px |

## O que **não** fica aqui

- **`wireguard.dll`** → vai em `installer/third-party/` (tem licença própria e
  não é versionada; veja `installer/third-party/README.md`).
- **`desjanjador.exe` / `desjanjador-service.exe`** → vêm de `dist/`, gerados pelo pipeline de
  release (`cargo build --release`), nunca commitados.
- Textos longos de licença → `installer/licenses/` (o `.iss` copia tudo de lá
  para `{app}\licenses`).

## Regra de ouro

Tudo que é derivado (binários, DLL de terceiro, ícone final) é produzido pelo
pipeline a partir de fontes versionadas — ou baixado com verificação de hash.
Nenhum binário é commitado neste repositório.
