# psvita-native

[English](README.md) · [Tutorial](https://fabegalo.github.io/native-projects/pt-br/tutorials/#psvita-native)

O psvita-native recompila código ARM e Thumb do PlayStation Vita antes da execução para rodar o software original no PC.

<p align="center">
  <img src="docs/assets/sceshell-374.png" width="740" alt="Logotipo da Sony Interactive Entertainment na inicialização do PS Vita" />
  <br />
  <sub>SceShell original do firmware 3.74 em execução no Windows x64. Captura de 960 × 544 pela GPU em software.</sub>
</p>

## O que já funciona

A entrada direta no sistema original do Vita chega ao logotipo de inicialização. Falta alcançar a **LiveArea**, abrir um jogo e voltar pelo botão PS. A sequência completa desde a energização e a jogabilidade de títulos comerciais ainda não foram verificadas.

No Windows x64, dois homebrews do VitaSDK exercitam o controle, a saída de vídeo e o áudio PCM. Ambos encerram normalmente. Uma amostra separada de GXM desenha um triângulo com os shaders originais. Veja os [programas testados e os limites atuais](docs/compatibility.md).

## Compilar e executar

Use um terminal de desenvolvimento do Windows x64 com CMake 3.24 ou superior, Ninja, Python 3.11 ou superior, ferramentas para C++20 e `clang-cl` no PATH. Na raiz do repositório, compile o ambiente de execução e rode os testes.

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=clang-cl -DCMAKE_CXX_COMPILER=clang-cl
cmake --build build --parallel 3
ctest --test-dir build --output-on-failure
python -m unittest discover -s tests -v
```

Para testar um homebrew, substitua `example.self` pelo seu arquivo autorizado. A preparação lê os [cabeçalhos do VitaSDK na revisão indicada](docs/testing.md#local-corpus-and-preparation-tools) em `.local/audit/vita-headers/db/360` ou `$VITASDK/share/vita-headers/db/360`.

```powershell
python scripts/psvn.py import content/homebrew/example.self
python scripts/psvn.py prepare content/homebrew/example.self
python scripts/psvn.py run content/homebrew/example.self --seconds 10
```

O comando `run` verifica o artefato preparado antes da execução. Para reproduzir o teste do sistema, siga as instruções de [preparação do firmware](docs/testing.md#original-pup-preparation) e [integração com a LiveArea](docs/testing.md#original-livearea-integration).

<details>
<summary>Controles e arquivos locais</summary>

Com a janela em foco, use as setas para o direcional, Z/X/C/V para Cruz/Círculo/Quadrado/Triângulo, Enter para Start, Espaço para Select e Q/E para L/R. A opção `--input-replay arquivo` aceita pares de tempo em milissegundos e máscara de botões, em ordem cronológica.

Mantenha os arquivos autorizados e os dados pessoais em `content/`, `firmware/`, `keys/` e `saves/`. O repositório exclui firmware, jogos, chaves, dados pessoais e traduções de código geradas localmente.

</details>

## Documentação e créditos

[Arquitetura](docs/architecture.md) · [Testes](docs/testing.md) · [Análise de referências](docs/reference-audit.md) · [Como contribuir](CONTRIBUTING.md)

Agradecemos ao VitaSDK pelos exemplos e cabeçalhos e ao vitarecomp pelo decodificador offline sob licença MIT. O código original do projeto e a documentação usam a licença [BSD-3-Clause](LICENSE). Veja os [avisos de terceiros](THIRD_PARTY_NOTICES.md). O projeto é independente da Sony.
