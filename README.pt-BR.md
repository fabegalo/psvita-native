# psvita-native

[English](README.md) · [Tutorial](https://fabegalo.github.io/native-projects/pt-br/tutorials/#psvita-native)

O psvita-native recompila código ARM e Thumb do PlayStation Vita antes da execução para rodar o software original no PC.

<p align="center">
  <img src="docs/assets/lego-the-hobbit.png" width="49%" alt="Primeira fase de LEGO O Hobbit" />
  <img src="docs/assets/home-screen.png" width="49%" alt="Tela inicial original do PS Vita com os ícones dos aplicativos" />
  <br />
  <sub>LEGO The Hobbit e a tela inicial do PS Vita no Windows x64.</sub>
</p>

## O que já funciona

O sistema original do Vita chega à tela inicial e à **LiveArea** por entrada direta e responde ao toque. Iniciar pela LiveArea abre o aplicativo original de Ajustes. O botão PS suspende o aplicativo e volta ao sistema, onde ele pode ser retomado ou fechado. Um jogo comercial instalado já abriu por ali e chegou à primeira fase. A sequência completa desde a energização ainda não foi verificada, e nenhum jogo comercial é certificado.

No Windows x64, dois homebrews do VitaSDK exercitam o controle, a saída de vídeo e o áudio PCM. Ambos encerram normalmente. Uma amostra separada de GXM desenha um triângulo com os shaders originais. Veja os [programas testados e os limites atuais](docs/compatibility.md).

## Download

A [página de releases](https://github.com/fabegalo/psvita-native/releases) tem uma prévia técnica para Windows 10 e 11 de 64 bits. Extraia em uma pasta onde você possa gravar e abra `psvita-native.exe`; o launcher baixa as ferramentas e guia o resto. Os arquivos de firmware e os jogos são por sua conta.

## Compilar e executar

Para desenvolver, use CMake 3.24 ou superior, Ninja, Python 3.11 ou superior e ferramentas para C++20; no Windows, um terminal de desenvolvimento com `clang-cl` no PATH. Na raiz do repositório, compile e rode os testes.

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=clang-cl -DCMAKE_CXX_COMPILER=clang-cl
cmake --build build --parallel 3
ctest --test-dir build --output-on-failure
python -m unittest discover -s tests -v
```

Para testar um homebrew, substitua `example.self` pelo seu arquivo autorizado. O primeiro `prepare` baixa o próprio compilador e as bibliotecas para `.local/tools`: cerca de 1 GB no Windows e 2,1 GB no Linux. Nada é instalado no sistema.

```powershell
python scripts/psvn.py import content/homebrew/example.self
python scripts/psvn.py prepare content/homebrew/example.self
python scripts/psvn.py run content/homebrew/example.self --seconds 10
```

O comando `run` verifica o artefato preparado antes da execução. Para reproduzir o teste do sistema, siga as instruções de [preparação do firmware](docs/testing.md#original-pup-preparation) e [integração com a LiveArea](docs/testing.md#original-livearea-integration).

## Launcher

O launcher guarda os seus jogos com as capas, instala um pacote com a licença, prepara o jogo e abre a tela inicial original com ele no cartão de memória. O CMake o compila junto com o ambiente de execução quando encontra o Qt 6.4 ou mais novo; acrescente `-DCMAKE_PREFIX_PATH=<pasta do Qt>` ao primeiro comando acima e abra `build/launcher/psvita-native.exe`. Na primeira vez que abre, ele instala sozinho todas as ferramentas de que precisa, até o Python, dentro da pasta do projeto. A página Console guia o resto: ela aponta para os arquivos de firmware na Sony, converte os que você escolher e cria um console com cartão de memória. A primeira preparação de um jogo demora.

Os mesmos passos funcionam no terminal:

```powershell
python scripts/session.py setup PSVUPDAT.PUP SYSTEMDATA.PUP
python scripts/session.py install content/games/jogo.pkg
python scripts/session.py prepare PCSB00000
python scripts/session.py play PCSB00000
```

O primeiro console é um PCH-1000. A página Console, ou `python scripts/session.py create-console pch-2000` (ou `vte-1000`), acrescenta um PCH-2000 (Slim) ou um PlayStation TV com seu próprio cartão de memória; `--console NOME` escolhe o console para preparar e jogar.

<details>
<summary>Controles e arquivos locais</summary>

Um controle funciona assim que é conectado. No teclado, com a janela em foco, use WASD e IJKL para os analógicos, as setas para o direcional, Z/X/C/V para Cruz/Círculo/Quadrado/Triângulo, Enter para Start, Espaço para Select, Q/E para L/R e Home para o botão PS. Qualquer tecla ou clique desperta o console em repouso. A opção `--input-replay arquivo` aceita pares de tempo em milissegundos e máscara de botões, em ordem cronológica.

Mantenha os arquivos autorizados e os dados pessoais em `content/`, `firmware/`, `keys/` e `saves/`. O repositório exclui firmware, jogos, chaves, dados pessoais e traduções de código geradas localmente.

</details>

## Documentação e créditos

[Arquitetura](docs/architecture.md) · [Testes](docs/testing.md) · [Análise de referências](docs/reference-audit.md) · [Como contribuir](CONTRIBUTING.md)

Agradecemos ao VitaSDK pelos exemplos e cabeçalhos e ao vitarecomp pelo decodificador offline sob licença MIT. O launcher usa o Qt 6 sob a LGPL-3.0. O código original do projeto e a documentação usam a licença [BSD-3-Clause](LICENSE). Veja os [avisos de terceiros](THIRD_PARTY_NOTICES.md). O projeto é independente da Sony.
