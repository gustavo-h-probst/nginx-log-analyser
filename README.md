# Analisador de Logs do Nginx

Ferramenta de linha de comando em Bash que lê um log de acesso do Nginx e mostra
os endereços IP, caminhos solicitados, códigos de status HTTP e agentes de
usuário mais frequentes.

Referência do projeto: <https://roadmap.sh/projects/nginx-log-analyser>

## Funcionalidades

- Os 5 (ou *N*) endereços IP, caminhos, códigos de status e agentes de usuário
  mais frequentes.
- Interpretação que segue a estrutura do Combined Log Format, em vez de separar
  as linhas por espaços. Assim, agentes de usuário com espaços e aspas escapadas
  são preservados.
- Entradas malformadas são ignoradas e contabilizadas, sem interromper a análise.
- O log é lido uma única vez, e o script não cria arquivos temporários.
- Saída colorida no terminal e texto simples nos demais casos.
- Códigos de saída distintos para erros de argumentos, do arquivo de entrada e
  de execução.

## Requisitos

- Linux com Bash 4 ou superior
- `awk` e `sort`

Não é preciso ser root, a menos que só o root possa ler o arquivo de log.

Os testes foram executados no Ubuntu 24.04 com Bash 5.2, usando mawk, gawk e o
awk do BusyBox. O script usa apenas recursos comuns e deve funcionar no Debian e
em outras distribuições, mas não foi testado nelas.

## Instalação

Copie o diretório `nginx-log-analyser` para a sua máquina e torne os scripts
executáveis:

```bash
cd nginx-log-analyser
chmod +x nginx-log-analyser.sh tests/test-nginx-log-analyser.sh
```

## Download do log de exemplo

O log de exemplo fica em `data/nginx-access.log`. Para baixá-lo, execute no
diretório do projeto:

```bash
curl -fL --create-dirs -o data/nginx-access.log \
  https://gist.githubusercontent.com/nilbuild/e66c3b9ea89a1a030d3b739eeeef22d0/raw/77fb3ac837a73c4f0206e78a236d885590b7ae35/nginx-access.log
```

## Utilização

```bash
# Analisar um arquivo de log
./nginx-log-analyser.sh data/nginx-access.log

# O mesmo, usando a opção --file
./nginx-log-analyser.sh --file /var/log/nginx/access.log

# Mostrar 10 resultados por seção
./nginx-log-analyser.sh --top 10 data/nginx-access.log

# Desativar as cores
./nginx-log-analyser.sh --no-color data/nginx-access.log

# Analisar um log compactado
./nginx-log-analyser.sh <(zcat /var/log/nginx/access.log.2.gz)
```

### Opções

| Opção | Descrição |
|---|---|
| `-f`, `--file FILE` | Arquivo de log a analisar (alternativa ao argumento posicional) |
| `-n`, `--top N` | Resultados por seção, de 1 a 999999999 (padrão: 5) |
| `--no-color` | Desativa as cores |
| `-h`, `--help` | Mostra a ajuda e encerra |
| `-V`, `--version` | Mostra a versão e encerra |
| `--` | Fim das opções, para nomes de arquivo que começam com `-` |

As formas `--file=FILE` e `--top=N` também funcionam. As cores também são
desativadas quando a saída não é um terminal ou quando a variável de ambiente
`NO_COLOR` não está vazia.

## Exemplo de saída

As mensagens da ferramenta são em inglês. Esta é a saída para o pequeno log usado
nos testes (`./nginx-log-analyser.sh --top 3 tests/fixtures/sample-access.log`):

```text
========================================
          NGINX LOG ANALYSER
========================================

File: tests/fixtures/sample-access.log
Total valid requests: 12
Malformed entries skipped: 4
Valid requests without a path: 1

----------------------------------------
TOP 3 IP ADDRESSES
----------------------------------------

203.0.113.10 - 5 requests
203.0.113.20 - 4 requests
2001:db8::1 - 2 requests

----------------------------------------
TOP 3 REQUESTED PATHS
----------------------------------------

/api/v1/users - 4 requests
/search?q=nginx&page=2 - 3 requests
/missing - 2 requests

----------------------------------------
TOP 3 RESPONSE STATUS CODES
----------------------------------------

200 - 5 requests
404 - 3 requests
201 - 1 requests

----------------------------------------
TOP 3 USER AGENTS
----------------------------------------

Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) - 4 requests
curl/8.0.1 - 3 requests
- - 2 requests

========================================
Analysis completed successfully.
========================================
```

Resultados com a mesma contagem são listados em ordem de bytes.

## Formato de log suportado

O Combined Log Format do Nginx:

```text
$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"
```

- Campos adicionais depois do agente de usuário, separados por espaço, são
  ignorados. É o caso de `"$http_x_forwarded_for"` no formato `main` do
  `nginx.conf` padrão.
- São aceitos endereços IPv4 e IPv6, além de `unix:`, que o Nginx registra para
  clientes conectados por socket Unix.
- Os parâmetros de consulta são mantidos: `/search?q=a` e `/search?q=b` são
  caminhos diferentes.
- Os valores são mostrados como aparecem no log. O Nginx grava `"` como `\x22`,
  por exemplo, e esse código não é convertido.
- Um agente de usuário vazio é contado como `-`, a forma como o Nginx registra um
  agente ausente.

## Tratamento de erros

Uma entrada é malformada quando não tem todos os campos acima na forma correta,
como uma linha truncada, um código de status inválido ou uma linha em branco.
Essas entradas são ignoradas, e o relatório informa quantas foram.

Algumas entradas completas não têm caminho, porque o cliente enviou uma
requisição vazia ou inválida (`"-"` ou `"\x16\x03\x01"`, geralmente com status
400). Elas contam para as estatísticas de IP, status e agente de usuário, mas não
para a de caminhos. Se houver alguma, o relatório informa quantas foram.

| Código de saída | Significado |
|---|---|
| `0` | Execução concluída com sucesso |
| `1` | Erro de execução, como um utilitário ausente |
| `2` | Argumentos inválidos, inclusive a falta do arquivo de log |
| `3` | Erro no arquivo de entrada: inexistente, sem permissão de leitura, vazio, um diretório ou sem nenhuma entrada válida |

As mensagens de erro são enviadas para a saída de erro padrão (stderr).

## Execução dos testes

```bash
./tests/test-nginx-log-analyser.sh
```

Os testes não precisam de acesso à rede nem de um servidor Nginx. Eles gravam
apenas em um diretório temporário, removido ao final. Dois grupos de verificações
dependem do ambiente e aparecem como pulados (`skip`) quando não podem ser
executados:

- A verificação de arquivo sem permissão de leitura exige um usuário que não
  seja root.
- As verificações de cores no terminal exigem o comando `script`, do util-linux.

## Limitações conhecidas

- Só o Combined Log Format é suportado. Formatos personalizados que alteram os
  campos anteriores ao agente de usuário e logs em JSON não são.
- Cada execução analisa um único arquivo.
- O uso de memória cresce com a quantidade de endereços IP, caminhos e agentes de
  usuário distintos, não com o número de linhas.
- Os endereços IP são verificados pela forma geral, não pelos intervalos válidos.
  Por isso, `999.1.1.1` é aceito.
- Caracteres de controle nos valores são mostrados como `?`, para proteger o
  terminal. Bytes NUL, que o próprio Nginx nunca grava, não são tratados de forma
  confiável.

## Licença

[MIT](LICENSE)
