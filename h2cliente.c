/*
 * Trabalho 8 - Cliente HTTP/2 com socket TCP
 * Sistemas Distribuidos - 2026/2
 * Aluno: Icaro Pereira - Matricula: XXXXXXXX
 *
 * compilar: gcc -Wall -o h2cliente h2cliente.c
 * usar:     ./h2cliente httpbin.org /get
 *           ./h2cliente httpbin.org /range/100000 300   (3o argumento opcional: limita o corpo mostrado)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/time.h>

#define PREFACIO "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

#define DATA          0x0
#define HEADERS       0x1
#define RST_STREAM    0x3
#define SETTINGS      0x4
#define PING          0x6
#define GOAWAY        0x7
#define WINDOW_UPDATE 0x8
#define CONTINUATION  0x9

/* cada flag e um bit do byte de flags */
#define END_STREAM  0x01   /* em SETTINGS e PING esse mesmo bit e o ACK */
#define END_HEADERS 0x04
#define PADDED      0x08
#define PRIORITY    0x20

typedef struct {
    int status;
    unsigned char *corpo;
    size_t tam, cap;
    int qtd_data;
    int acabou;
} resposta;

/* bloco de cabecalhos que pode chegar picado em HEADERS + CONTINUATION */
uint8_t *bloco = NULL;
size_t tam_bloco = 0;
int bloco_fecha_stream = 0;

/* ---------------- HPACK: tabelas ---------------- */

const char *estatica[62][2] = {
    {"", ""}, {":authority", ""}, {":method", "GET"}, {":method", "POST"},
    {":path", "/"}, {":path", "/index.html"}, {":scheme", "http"}, {":scheme", "https"},
    {":status", "200"}, {":status", "204"}, {":status", "206"}, {":status", "304"},
    {":status", "400"}, {":status", "404"}, {":status", "500"}, {"accept-charset", ""},
    {"accept-encoding", "gzip, deflate"}, {"accept-language", ""}, {"accept-ranges", ""},
    {"accept", ""}, {"access-control-allow-origin", ""}, {"age", ""}, {"allow", ""},
    {"authorization", ""}, {"cache-control", ""}, {"content-disposition", ""},
    {"content-encoding", ""}, {"content-language", ""}, {"content-length", ""},
    {"content-location", ""}, {"content-range", ""}, {"content-type", ""}, {"cookie", ""},
    {"date", ""}, {"etag", ""}, {"expect", ""}, {"expires", ""}, {"from", ""}, {"host", ""},
    {"if-match", ""}, {"if-modified-since", ""}, {"if-none-match", ""}, {"if-range", ""},
    {"if-unmodified-since", ""}, {"last-modified", ""}, {"link", ""}, {"location", ""},
    {"max-forwards", ""}, {"proxy-authenticate", ""}, {"proxy-authorization", ""},
    {"range", ""}, {"referer", ""}, {"refresh", ""}, {"retry-after", ""}, {"server", ""},
    {"set-cookie", ""}, {"strict-transport-security", ""}, {"transfer-encoding", ""},
    {"user-agent", ""}, {"vary", ""}, {"via", ""}, {"www-authenticate", ""}
};

/* tabela dinamica, posicao 0 = entrada mais nova (indice 62) */
char *din_nome[128], *din_valor[128];
int qtd_din = 0;
unsigned ocupado_din = 0, limite_din = 4096;

/* codigos huffman da RFC 7541 (apendice B): {codigo, bits} */
const struct { uint32_t cod; uint8_t bits; } huff[257] = {
    {0x1ff8,13}, {0x7fffd8,23}, {0xfffffe2,28}, {0xfffffe3,28}, {0xfffffe4,28}, {0xfffffe5,28},
    {0xfffffe6,28}, {0xfffffe7,28}, {0xfffffe8,28}, {0xffffea,24}, {0x3ffffffc,30}, {0xfffffe9,28},
    {0xfffffea,28}, {0x3ffffffd,30}, {0xfffffeb,28}, {0xfffffec,28}, {0xfffffed,28}, {0xfffffee,28},
    {0xfffffef,28}, {0xffffff0,28}, {0xffffff1,28}, {0xffffff2,28}, {0x3ffffffe,30}, {0xffffff3,28},
    {0xffffff4,28}, {0xffffff5,28}, {0xffffff6,28}, {0xffffff7,28}, {0xffffff8,28}, {0xffffff9,28},
    {0xffffffa,28}, {0xffffffb,28}, {0x14,6}, {0x3f8,10}, {0x3f9,10}, {0xffa,12},
    {0x1ff9,13}, {0x15,6}, {0xf8,8}, {0x7fa,11}, {0x3fa,10}, {0x3fb,10},
    {0xf9,8}, {0x7fb,11}, {0xfa,8}, {0x16,6}, {0x17,6}, {0x18,6},
    {0x0,5}, {0x1,5}, {0x2,5}, {0x19,6}, {0x1a,6}, {0x1b,6},
    {0x1c,6}, {0x1d,6}, {0x1e,6}, {0x1f,6}, {0x5c,7}, {0xfb,8},
    {0x7ffc,15}, {0x20,6}, {0xffb,12}, {0x3fc,10}, {0x1ffa,13}, {0x21,6},
    {0x5d,7}, {0x5e,7}, {0x5f,7}, {0x60,7}, {0x61,7}, {0x62,7},
    {0x63,7}, {0x64,7}, {0x65,7}, {0x66,7}, {0x67,7}, {0x68,7},
    {0x69,7}, {0x6a,7}, {0x6b,7}, {0x6c,7}, {0x6d,7}, {0x6e,7},
    {0x6f,7}, {0x70,7}, {0x71,7}, {0x72,7}, {0xfc,8}, {0x73,7},
    {0xfd,8}, {0x1ffb,13}, {0x7fff0,19}, {0x1ffc,13}, {0x3ffc,14}, {0x22,6},
    {0x7ffd,15}, {0x3,5}, {0x23,6}, {0x4,5}, {0x24,6}, {0x5,5},
    {0x25,6}, {0x26,6}, {0x27,6}, {0x6,5}, {0x74,7}, {0x75,7},
    {0x28,6}, {0x29,6}, {0x2a,6}, {0x7,5}, {0x2b,6}, {0x76,7},
    {0x2c,6}, {0x8,5}, {0x9,5}, {0x2d,6}, {0x77,7}, {0x78,7},
    {0x79,7}, {0x7a,7}, {0x7b,7}, {0x7ffe,15}, {0x7fc,11}, {0x3ffd,14},
    {0x1ffd,13}, {0xffffffc,28}, {0xfffe6,20}, {0x3fffd2,22}, {0xfffe7,20}, {0xfffe8,20},
    {0x3fffd3,22}, {0x3fffd4,22}, {0x3fffd5,22}, {0x7fffd9,23}, {0x3fffd6,22}, {0x7fffda,23},
    {0x7fffdb,23}, {0x7fffdc,23}, {0x7fffdd,23}, {0x7fffde,23}, {0xffffeb,24}, {0x7fffdf,23},
    {0xffffec,24}, {0xffffed,24}, {0x3fffd7,22}, {0x7fffe0,23}, {0xffffee,24}, {0x7fffe1,23},
    {0x7fffe2,23}, {0x7fffe3,23}, {0x7fffe4,23}, {0x1fffdc,21}, {0x3fffd8,22}, {0x7fffe5,23},
    {0x3fffd9,22}, {0x7fffe6,23}, {0x7fffe7,23}, {0xffffef,24}, {0x3fffda,22}, {0x1fffdd,21},
    {0xfffe9,20}, {0x3fffdb,22}, {0x3fffdc,22}, {0x7fffe8,23}, {0x7fffe9,23}, {0x1fffde,21},
    {0x7fffea,23}, {0x3fffdd,22}, {0x3fffde,22}, {0xfffff0,24}, {0x1fffdf,21}, {0x3fffdf,22},
    {0x7fffeb,23}, {0x7fffec,23}, {0x1fffe0,21}, {0x1fffe1,21}, {0x3fffe0,22}, {0x1fffe2,21},
    {0x7fffed,23}, {0x3fffe1,22}, {0x7fffee,23}, {0x7fffef,23}, {0xfffea,20}, {0x3fffe2,22},
    {0x3fffe3,22}, {0x3fffe4,22}, {0x7ffff0,23}, {0x3fffe5,22}, {0x3fffe6,22}, {0x7ffff1,23},
    {0x3ffffe0,26}, {0x3ffffe1,26}, {0xfffeb,20}, {0x7fff1,19}, {0x3fffe7,22}, {0x7ffff2,23},
    {0x3fffe8,22}, {0x1ffffec,25}, {0x3ffffe2,26}, {0x3ffffe3,26}, {0x3ffffe4,26}, {0x7ffffde,27},
    {0x7ffffdf,27}, {0x3ffffe5,26}, {0xfffff1,24}, {0x1ffffed,25}, {0x7fff2,19}, {0x1fffe3,21},
    {0x3ffffe6,26}, {0x7ffffe0,27}, {0x7ffffe1,27}, {0x3ffffe7,26}, {0x7ffffe2,27}, {0xfffff2,24},
    {0x1fffe4,21}, {0x1fffe5,21}, {0x3ffffe8,26}, {0x3ffffe9,26}, {0xffffffd,28}, {0x7ffffe3,27},
    {0x7ffffe4,27}, {0x7ffffe5,27}, {0xfffec,20}, {0xfffff3,24}, {0xfffed,20}, {0x1fffe6,21},
    {0x3fffe9,22}, {0x1fffe7,21}, {0x1fffe8,21}, {0x7ffff3,23}, {0x3fffea,22}, {0x3fffeb,22},
    {0x1ffffee,25}, {0x1ffffef,25}, {0xfffff4,24}, {0xfffff5,24}, {0x3ffffea,26}, {0x7ffff4,23},
    {0x3ffffeb,26}, {0x7ffffe6,27}, {0x3ffffec,26}, {0x3ffffed,26}, {0x7ffffe7,27}, {0x7ffffe8,27},
    {0x7ffffe9,27}, {0x7ffffea,27}, {0x7ffffeb,27}, {0xffffffe,28}, {0x7ffffec,27}, {0x7ffffed,27},
    {0x7ffffee,27}, {0x7ffffef,27}, {0x7fffff0,27}, {0x3ffffee,26}, {0x3fffffff,30},
};

int arvore[520][2], simbolo[520], qtd_nos = 1;

/* ---------------- rede ---------------- */

int conectar(const char *host)
{
    struct addrinfo dicas = {0}, *lista, *p;
    int sock = -1;
    dicas.ai_family = AF_UNSPEC;
    dicas.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, "80", &dicas, &lista) != 0)
        return -1;
    for (p = lista; p; p = p->ai_next) {
        sock = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (sock >= 0 && connect(sock, p->ai_addr, p->ai_addrlen) == 0)
            break;
        if (sock >= 0) close(sock);
        sock = -1;
    }
    freeaddrinfo(lista);
    struct timeval espera = {15, 0};   /* nao fica travado se o servidor sumir */
    if (sock >= 0)
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &espera, sizeof(espera));
    return sock;
}

/* recv pode devolver pedaco, entao repete ate ler n bytes */
int ler_n(int sock, uint8_t *buf, size_t n)
{
    while (n > 0) {
        ssize_t r = recv(sock, buf, n, 0);
        if (r <= 0) return 0;
        buf += r;
        n -= r;
    }
    return 1;
}

const char *nome_tipo(int t)
{
    const char *nomes[] = {"DATA", "HEADERS", "PRIORITY", "RST_STREAM", "SETTINGS",
                           "PUSH_PROMISE", "PING", "GOAWAY", "WINDOW_UPDATE", "CONTINUATION"};
    return t <= 9 ? nomes[t] : "?";
}

void mostrar_frame(const char *dir, uint32_t tam, int tipo, int flags, uint32_t stream)
{
    printf("%s %-13s tam=%-6u flags=0x%02x stream=%u\n", dir, nome_tipo(tipo), tam, flags, stream);
}

/* le/escreve 32 bits em big-endian: << e >> levam cada byte pra sua posicao, | junta */
uint32_t ler32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3];
}

void escrever32(uint8_t *p, uint32_t v)
{
    p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v;
}

/*
 * cabecalho de 9 bytes: tamanho (24 bits) | tipo (8) | flags (8) | R + stream (31 bits)
 * & 0xff pega so 1 byte, & 0x7f zera o bit reservado R
 */
void enviar_frame(int sock, int tipo, int flags, uint32_t stream, const uint8_t *dados, uint32_t tam)
{
    uint8_t cab[9];
    cab[0] = (tam >> 16) & 0xff;
    cab[1] = (tam >> 8) & 0xff;
    cab[2] = tam & 0xff;
    cab[3] = tipo;
    cab[4] = flags;
    escrever32(cab + 5, stream & 0x7fffffff);
    mostrar_frame(">>> enviado ", tam, tipo, flags, stream);
    send(sock, cab, 9, 0);
    if (tam) send(sock, dados, tam, 0);
}

/* WINDOW_UPDATE: 4 bytes com o incremento da janela (31 bits) */
void liberar_janela(int sock, uint32_t stream, uint32_t qtd)
{
    uint8_t p[4];
    escrever32(p, qtd & 0x7fffffff);
    enviar_frame(sock, WINDOW_UPDATE, 0, stream, p, 4);
}

/* ---------------- HPACK: escrita (requisicao) ---------------- */

/* inteiro com prefixo de n bits: cabe no prefixo vai direto, senao
 * completa em bytes de 7 bits com 0x80 ligado indicando que tem mais */
int hp_escreve_int(uint8_t *d, uint32_t v, int nbits, uint8_t fixo)
{
    uint32_t max = (1u << nbits) - 1;
    int n = 0;
    if (v < max) { d[n++] = fixo | v; return n; }
    d[n++] = fixo | max;
    for (v -= max; v >= 128; v >>= 7)
        d[n++] = (v & 0x7f) | 0x80;
    d[n++] = v;
    return n;
}

/* campo literal sem indexacao e nome novo: 0x00, tam nome, nome, tam valor, valor.
 * bit H = 0 no tamanho, ou seja, texto puro sem huffman */
int hp_escreve_campo(uint8_t *d, const char *nome, const char *valor)
{
    int n = 0;
    d[n++] = 0x00;
    n += hp_escreve_int(d + n, strlen(nome), 7, 0);
    memcpy(d + n, nome, strlen(nome)); n += strlen(nome);
    n += hp_escreve_int(d + n, strlen(valor), 7, 0);
    memcpy(d + n, valor, strlen(valor)); n += strlen(valor);
    return n;
}

/* ---------------- HPACK: leitura (resposta) ---------------- */

void montar_arvore(void)
{
    memset(arvore, 0, sizeof(arvore));
    for (int s = 0; s < 257; s++) {
        int no = 0;
        for (int i = huff[s].bits - 1; i >= 0; i--) {
            int bit = (huff[s].cod >> i) & 1;   /* isola o bit i do codigo */
            if (!arvore[no][bit]) {
                simbolo[qtd_nos] = -1;
                arvore[no][bit] = qtd_nos++;
            }
            no = arvore[no][bit];
        }
        simbolo[no] = s;
    }
    simbolo[0] = -1;
}

/* anda na arvore bit a bit; sobra no final = padding (ate 7 bits) */
int huffman(const uint8_t *in, size_t tam, char *out)
{
    int no = 0, n = 0;
    for (size_t i = 0; i < tam; i++)
        for (int b = 7; b >= 0; b--) {
            no = arvore[no][(in[i] >> b) & 1];
            if (!no) return -1;
            if (simbolo[no] >= 0) {
                if (simbolo[no] == 256) return -1;
                out[n++] = simbolo[no];
                no = 0;
            }
        }
    out[n] = '\0';
    return n;
}

/* inverso do hp_escreve_int: & max tira os bits de tipo do 1o byte */
int hp_le_int(const uint8_t *b, size_t tam, size_t *pos, int nbits, uint32_t *v)
{
    uint32_t max = (1u << nbits) - 1;
    if (*pos >= tam) return -1;
    *v = b[(*pos)++] & max;
    if (*v < max) return 0;
    int desl = 0;
    uint8_t c;
    do {
        if (*pos >= tam || desl > 28) return -1;
        c = b[(*pos)++];
        *v += (uint32_t)(c & 0x7f) << desl;
        desl += 7;
    } while (c & 0x80);
    return 0;
}

char *hp_le_string(const uint8_t *b, size_t tam, size_t *pos)
{
    if (*pos >= tam) return NULL;
    int com_huffman = b[*pos] & 0x80;   /* primeiro bit = H */
    uint32_t n;
    if (hp_le_int(b, tam, pos, 7, &n) < 0 || *pos + n > tam) return NULL;
    char *s = malloc(n * 2 + 1);
    if (com_huffman) {
        if (huffman(b + *pos, n, s) < 0) { free(s); return NULL; }
    } else {
        memcpy(s, b + *pos, n);
        s[n] = '\0';
    }
    *pos += n;
    return s;
}

void din_remover_velha(void)
{
    qtd_din--;
    ocupado_din -= strlen(din_nome[qtd_din]) + strlen(din_valor[qtd_din]) + 32;
    free(din_nome[qtd_din]);
    free(din_valor[qtd_din]);
}

void din_inserir(const char *nome, const char *valor)
{
    unsigned custo = strlen(nome) + strlen(valor) + 32;
    while (qtd_din > 0 && ocupado_din + custo > limite_din)
        din_remover_velha();
    if (custo > limite_din) return;
    memmove(din_nome + 1, din_nome, qtd_din * sizeof(char *));
    memmove(din_valor + 1, din_valor, qtd_din * sizeof(char *));
    din_nome[0] = strdup(nome);
    din_valor[0] = strdup(valor);
    qtd_din++;
    ocupado_din += custo;
}

/* 1..61 tabela estatica, 62+ tabela dinamica */
int buscar(uint32_t i, const char **nome, const char **valor)
{
    if (i >= 1 && i <= 61) { *nome = estatica[i][0]; *valor = estatica[i][1]; return 0; }
    if (i >= 62 && i - 62 < (uint32_t)qtd_din) { *nome = din_nome[i - 62]; *valor = din_valor[i - 62]; return 0; }
    return -1;
}

/*
 * o comeco do 1o byte diz o tipo de campo (por isso as mascaras):
 * 1xxxxxxx indexado | 01xxxxxx literal guardado na tabela
 * 001xxxxx muda tamanho da tabela | 0000xxxx/0001xxxx literal sem guardar
 */
int decodificar_cabecalhos(const uint8_t *b, size_t tam, resposta *r)
{
    size_t pos = 0;
    while (pos < tam) {
        uint8_t c = b[pos];
        uint32_t idx;
        const char *n, *v;
        char *nome = NULL, *valor = NULL;

        if (c & 0x80) {
            if (hp_le_int(b, tam, &pos, 7, &idx) < 0 || buscar(idx, &n, &v) < 0) return -1;
            nome = strdup(n);
            valor = strdup(v);
        } else if ((c & 0xe0) == 0x20) {
            if (hp_le_int(b, tam, &pos, 5, &limite_din) < 0 || limite_din > 4096) return -1;
            while (ocupado_din > limite_din) din_remover_velha();
            continue;
        } else {
            int nbits = (c & 0xc0) == 0x40 ? 6 : 4;
            if (hp_le_int(b, tam, &pos, nbits, &idx) < 0) return -1;
            if (idx == 0)
                nome = hp_le_string(b, tam, &pos);
            else if (buscar(idx, &n, &v) == 0)
                nome = strdup(n);
            valor = hp_le_string(b, tam, &pos);
            if (!nome || !valor) { free(nome); free(valor); return -1; }
            if (nbits == 6) din_inserir(nome, valor);
        }

        printf("      %-28s %s\n", nome, valor);
        if (strcmp(nome, ":status") == 0) r->status = atoi(valor);
        free(nome);
        free(valor);
    }
    return 0;
}

/* ---------------- tratamento dos frames ---------------- */

void juntar_bloco(const uint8_t *p, size_t n)
{
    bloco = realloc(bloco, tam_bloco + n + 1);
    memcpy(bloco + tam_bloco, p, n);
    tam_bloco += n;
}

void fechar_bloco(resposta *r)
{
    if (decodificar_cabecalhos(bloco, tam_bloco, r) < 0)
        printf("      erro no HPACK\n");
    printf("\n   >> STATUS: %d\n\n", r->status);
    if (bloco_fecha_stream) r->acabou = 1;
    tam_bloco = 0;
}

/* HEADERS: [pad len se PADDED] [5 bytes se PRIORITY] bloco hpack [padding] */
void tratar_headers(const uint8_t *p, uint32_t tam, int flags, resposta *r)
{
    uint32_t ini = 0, pad = 0;
    if (flags & PADDED) { pad = p[0]; ini = 1; }
    if (flags & PRIORITY) ini += 5;
    if (ini + pad > tam) return;
    tam_bloco = 0;
    bloco_fecha_stream = flags & END_STREAM;
    juntar_bloco(p + ini, tam - ini - pad);
    if (flags & END_HEADERS) fechar_bloco(r);
}

/* DATA: [pad len se PADDED] dados [padding]. a janela devolvida conta o frame todo */
void tratar_data(int sock, const uint8_t *p, uint32_t tam, int flags, uint32_t stream, resposta *r)
{
    const uint8_t *dados = p;
    uint32_t n = tam;
    if (flags & PADDED) {
        if (tam < 1 || p[0] + 1u > tam) return;
        dados = p + 1;
        n = tam - 1 - p[0];
        printf("      padding de %u bytes descartado\n", p[0]);
    }
    if (r->tam + n + 1 > r->cap) {
        r->cap = (r->tam + n + 1) * 2;
        r->corpo = realloc(r->corpo, r->cap);
    }
    memcpy(r->corpo + r->tam, dados, n);
    r->tam += n;
    r->qtd_data++;
    printf("      %u bytes de dados (total %zu)\n", n, r->tam);

    if (tam > 0) {
        liberar_janela(sock, 0, tam);                         /* janela da conexao */
        if (!(flags & END_STREAM)) liberar_janela(sock, stream, tam);  /* janela do stream */
    }
    if (flags & END_STREAM) r->acabou = 1;
}

/* ---------------- main ---------------- */

int main(int argc, char *argv[])
{
    if (argc < 3) {
        printf("uso: %s <servidor> <caminho> [limite]\n", argv[0]);
        return 1;
    }
    char *host = argv[1], *caminho = argv[2];
    long limite = argc > 3 ? atol(argv[3]) : 0;
    if (caminho[0] != '/' || strlen(caminho) > 1000) {
        printf("caminho invalido\n");
        return 1;
    }

    montar_arvore();
    int sock = conectar(host);
    if (sock < 0) {
        printf("nao conectou em %s:80\n", host);
        return 1;
    }
    printf("conectado em %s:80\n\n", host);

    /* 1) prefacio + SETTINGS (cada parametro = 2 bytes de id + 4 de valor) */
    send(sock, PREFACIO, strlen(PREFACIO), 0);
    printf(">>> enviado  PREFACIO (24 bytes)\n");
    uint8_t cfg[6] = {0x00, 0x02, 0, 0, 0, 0};   /* ENABLE_PUSH = 0 */
    enviar_frame(sock, SETTINGS, 0, 0, cfg, 6);

    /* 2) GET no stream 1, tudo em HPACK literal */
    uint8_t req[2048];
    int n = 0;
    n += hp_escreve_campo(req + n, ":method", "GET");
    n += hp_escreve_campo(req + n, ":scheme", "http");
    n += hp_escreve_campo(req + n, ":path", caminho);
    n += hp_escreve_campo(req + n, ":authority", host);
    n += hp_escreve_campo(req + n, "user-agent", "h2cliente-icaro");
    enviar_frame(sock, HEADERS, END_STREAM | END_HEADERS, 1, req, n);

    /* 3) loop lendo frames ate o stream 1 acabar */
    resposta r = {0};
    int parar = 0;
    while (!r.acabou && !parar) {
        uint8_t cab[9];
        if (!ler_n(sock, cab, 9)) {
            printf("conexao fechada pelo servidor\n");
            break;
        }
        uint32_t tam = (cab[0] << 16) | (cab[1] << 8) | cab[2];
        int tipo = cab[3], flags = cab[4];
        uint32_t stream = ler32(cab + 5) & 0x7fffffff;   /* ignora o bit R */

        uint8_t *p = malloc(tam + 1);
        if (tam && !ler_n(sock, p, tam)) { free(p); break; }
        mostrar_frame("<<< recebido", tam, tipo, flags, stream);

        switch (tipo) {
        case SETTINGS:
            if (!(flags & END_STREAM)) {
                for (uint32_t i = 0; i + 6 <= tam; i += 6)
                    printf("      param 0x%x = %u\n", (p[i] << 8) | p[i + 1], ler32(p + i + 2));
                enviar_frame(sock, SETTINGS, 0x01, 0, NULL, 0);   /* ACK */
            }
            break;
        case HEADERS:
            tratar_headers(p, tam, flags, &r);
            break;
        case CONTINUATION:
            juntar_bloco(p, tam);
            if (flags & END_HEADERS) fechar_bloco(&r);
            break;
        case DATA:
            tratar_data(sock, p, tam, flags, stream, &r);
            break;
        case PING:
            if (!(flags & 0x01)) enviar_frame(sock, PING, 0x01, 0, p, tam);
            break;
        case WINDOW_UPDATE:
            printf("      incremento %u\n", ler32(p) & 0x7fffffff);
            break;
        case RST_STREAM:
        case GOAWAY:
            if (tam >= (tipo == GOAWAY ? 8u : 4u))
                printf("      servidor encerrou (erro %u)\n", ler32(p + (tipo == GOAWAY ? 4 : 0)));
            parar = 1;
            break;
        }
        free(p);
    }

    /* 4) mostra o corpo */
    if (r.acabou) {
        printf("\n---------- corpo (%zu bytes, %d frames DATA) ----------\n", r.tam, r.qtd_data);
        size_t mostrar = (limite > 0 && (size_t)limite < r.tam) ? (size_t)limite : r.tam;
        fwrite(r.corpo, 1, mostrar, stdout);
        if (mostrar < r.tam) printf("\n... (mais %zu bytes)", r.tam - mostrar);
        printf("\n-------------------------------------------------------\n\n");
    }

    /* 5) GOAWAY: ultimo stream do servidor = 0, erro = 0 (NO_ERROR) */
    uint8_t tchau[8] = {0};
    enviar_frame(sock, GOAWAY, 0, 0, tchau, 8);
    close(sock);

    free(r.corpo);
    free(bloco);
    while (qtd_din > 0) din_remover_velha();
    return 0;
}