<div align="center">

<img src="docs/assets/psvita-native-banner.webp" alt="Arte conceitual do psvita-native: PlayStation Vita, processador ARM e recompilação AOT" width="100%" />

</div>

<sub>Arte conceitual, não uma captura de firmware, LiveArea ou jogo do PS Vita em execução.</sub>

# psvita-native

**Software original do PlayStation Vita por recompilação nativa AOT genérica e offline.**

[English](README.md) · [Português (Brasil)](README.pt-BR.md) · [Arquitetura](docs/architecture.md) · [Auditoria](docs/reference-audit.md) · [Testes](docs/testing.md) · [Compatibilidade](docs/compatibility.md)

Pesquisa para um único runtime C++20/CMake para PS Vita 1000, PS Vita 2000 e
PlayStation TV. Windows x64 primeiro; Linux x64 e macOS Apple Silicon depois.
Código e documentação próprios sob [BSD-3-Clause](LICENSE).

**Estado atual: execução AOT offline inicial em Windows x64.** Dois homebrews
VitaSDK sem alterações executam código ARM/Thumb original no mesmo runtime, com
vídeo por framebuffer, entrada virtual e reprodução de PCM. O mantenedor confirmou
ouvir o tom do exemplo de áudio. A SceLibKernel original do firmware 3.74 também
inicializa e atende os dois homebrews por exports preparados em AOT.
Os dois exemplos também completam seus caminhos originais de encerramento com status zero.
Transferências GXM de fill/cópia em software produzem pixels verificados e respondem
à entrada reproduzida. Cenas/shaders USSE, LiveArea e jogos comerciais ainda não
executam. Nenhum modelo ou firmware
está certificado. [D1–D6 estão aprovadas](docs/architecture.md#approved-decisions).

## Experiência obrigatória

`POWER ON → inicialização do sistema → firmware original → LiveArea original → jogo → botão PS → LiveArea → retomar ou encerrar jogo`

O launcher de gerenciamento importa, identifica e prepara o software local do
usuário. A LiveArea deve executar código e recursos originais fornecidos pelo
usuário. Inicialização direta opcional utiliza o mesmo runtime e dispositivos.
Entrada no shell sobre HLE e boot desde o reset físico são níveis de evidência distintos.

## Arquitetura

Sete componentes compartilhados com a [família de projetos native](docs/reference-audit.md#native-project-family):

1. Launcher, importação e preparação.
2. Catálogo, identificação e verificação de conteúdo.
3. Preparação AOT offline e execução nativa.
4. Runtime único de compatibilidade, kernel e HLE.
5. GPU Original e Native/Enhanced compartilhando o estado do console.
6. Sistema original, firmware, LiveArea e jogos.
7. Supervisor de sessões e adaptadores de plataforma.

A cobertura ARM/Thumb e VFP/NEON é parcial. Há uma thread da aplicação e threads
separadas para inicialização das dependências, memória com limites e permissões,
vínculos entre módulos nativos, TLS por thread, mutexes sem contenção, framebuffer,
áudio PCM e controles. Escalonamento multicore, MMU/caches, interrupções,
GXM/USSE, ciclo de módulos, NGS/codecs, armazenamento e ciclo da LiveArea
continuam sendo trabalho necessário. Caminhos sem suporte param explicitamente.

Sem JIT ou fallback interpretado silencioso de CPU, ports individuais, sucesso
falso de serviços, shell recriado ou efeitos omitidos. Variantes desconhecidas
de código devem parar e ser preparadas offline. Melhorias gráficas devem preservar
lógica original, efeitos, física, áudio e temporização do console.

## Evidências e conteúdo

Importação, geração de C, compilação, execução original, vídeo, som audível,
entrada, gameplay e suspensão/retomada são resultados separados. A primeira
validação funcional exige homebrew autorizado com vídeo e áudio produzidos pelo
programa original e entrada funcionando; a LiveArea utilizará os mesmos contratos.

Forneça software e firmware autorizados localmente. Não versionar jogos, firmware,
chaves, estado pessoal ou traduções de binários proprietários. Nenhum conteúdo
desse tipo é incluído. [deps.lock.json](deps.lock.json) separa referências fixadas
para auditoria das dependências integradas; somente o decoder offline MIT está integrado.
Vita3K e Nativ são referências técnicas. Disponibilidade e licença do VitaRT
continuam sem confirmação.

## Compilar e executar

Use ambiente de desenvolvimento Windows x64 com C++20, CMake 3.24+, Ninja,
Python 3.11+ e `clang-cl` no PATH. O CLI espera o layout abaixo. A sessão nativa
usa o runtime deste projeto e os adaptadores Windows; a decodificação da CPU
ocorre durante a preparação offline.

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=clang-cl -DCMAKE_CXX_COMPILER=clang-cl
cmake --build build --parallel 3
ctest --test-dir build --output-on-failure
python -m unittest discover -s tests -v
python scripts/psvn.py import content/homebrew/exemplo.self
python scripts/psvn.py prepare content/homebrew/exemplo.self
python scripts/psvn.py run content/homebrew/exemplo.self --seconds 10
```

A preparação lê nomes de imports da base VitaSDK `db/360` em
`.local/audit/vita-headers/db/360` ou `$VITASDK/share/vita-headers/db/360`.
As revisões utilizadas estão em [testes](docs/testing.md). `run` verifica um
artefato existente e não recompila código ausente. Com a janela em foco:
setas, Z/X/C/V, Enter, Espaço e Q/E correspondem a direcional,
Cross/Circle/Square/Triangle, Start, Select e L/R.
`--input-replay arquivo` aceita pares ordenados `milissegundos máscara_botões`.

Pastas locais: `content/games/` para jogos, `content/homebrew/` para homebrews,
`firmware/` para firmware, `keys/` e `saves/`. Crie conforme necessário; o Git
ignora essas pastas. Importar PKG/PUP identifica o contêiner. A
[preparação externa offline do firmware](docs/testing.md#original-pup-preparation)
extraiu o PUP fornecido. Instalação de pacotes e execução de jogos comerciais
continuam pendentes.

Consulte [estado e bloqueios](docs/compatibility.md), [critérios de teste](docs/testing.md),
[contribuição](CONTRIBUTING.md) e [dependências](THIRD_PARTY_NOTICES.md).
Projeto independente, sem afiliação com a Sony; marcas pertencem aos seus titulares.
