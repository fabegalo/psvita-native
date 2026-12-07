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

**Estado atual: auditoria das referências e propostas arquiteturais. Não há
recompilador, runtime, launcher ou execução de software original implementados
neste repositório. Nenhum modelo, firmware ou jogo tem compatibilidade certificada.**
As [decisões pendentes](docs/architecture.md#decisions-awaiting-approval) precisam
de validação do mantenedor antes da integração de execução.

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

ARMv7-A/Cortex-A9, Thumb-2, VFP/NEON, multicore, memória/MMU/caches, interrupções,
SGX543MP4+/GXM/USSE, módulos/NIDs, áudio/NGS/codecs/vídeo, controles/toque/sensores,
armazenamento e ciclo de vida são trabalho necessário, não recursos já implementados.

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
para auditoria das dependências integradas; **nenhuma está integrada**.
Vita3K e Nativ são referências técnicas. Disponibilidade e licença do VitaRT
continuam sem confirmação.

## Verificações

```powershell
python -m unittest discover -s tests -v
```

Verifica apenas links locais e metadados da auditoria. Ainda não existe comando
para compilar ou executar software Vita. Os alvos C++20/CMake acompanharão a
primeira implementação funcional aprovada; um build vazio não comprovaria execução.

Consulte [estado e bloqueios](docs/compatibility.md), [critérios de teste](docs/testing.md),
[contribuição](CONTRIBUTING.md) e [dependências](THIRD_PARTY_NOTICES.md).
Projeto independente, sem afiliação com a Sony; marcas pertencem aos seus titulares.
