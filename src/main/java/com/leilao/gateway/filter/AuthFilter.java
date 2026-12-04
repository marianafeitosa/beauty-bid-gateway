package com.leilao.gateway.filter;

import org.springframework.beans.factory.annotation.Value;

import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;

import org.springframework.core.Ordered;

import org.springframework.http.HttpCookie;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;

import org.springframework.stereotype.Component;

import org.springframework.web.server.ServerWebExchange;

import reactor.core.publisher.Mono;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import java.nio.charset.StandardCharsets;

import java.security.MessageDigest;

import java.time.Instant;

import java.util.Base64;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class AuthFilter
        implements GlobalFilter, Ordered {

    @Value("${jwt.secret}")
    private String secret;

    private static final Pattern SUB_PATTERN =
            Pattern.compile(
                    "\"sub\"\\s*:\\s*\"([^\"]+)\""
            );

    private static final Pattern ROLE_PATTERN =
            Pattern.compile(
                    "\"role\"\\s*:\\s*\"([^\"]+)\""
            );

    private static final Pattern EXP_PATTERN =
            Pattern.compile(
                    "\"exp\"\\s*:\\s*(\\d+)"
            );

    private static final Pattern ALG_PATTERN =
            Pattern.compile(
                    "\"alg\"\\s*:\\s*\"HS256\""
            );


    @Override
    public Mono<Void> filter(
            ServerWebExchange exchange,
            GatewayFilterChain chain
    ) {

        String path =
                exchange
                        .getRequest()
                        .getURI()
                        .getPath();

        HttpMethod method =
                exchange
                        .getRequest()
                        .getMethod();


        /*
         * OPTIONS é usado pelo navegador
         * para requisições CORS.
         */
        if (
                HttpMethod.OPTIONS.equals(method)
        ) {

            return chain.filter(
                    exchange
            );
        }


        /*
         * LOGIN E CADASTRO SÃO PÚBLICOS.
         */
        if (
                "/api/auth/login".equals(path)
                        ||
                        "/api/auth/register".equals(path)
        ) {

            return chain.filter(
                    limparHeadersInternos(
                            exchange
                    )
            );
        }


        /*
         * CONSULTA DE LEILÕES É PÚBLICA.
         */
        if (
                HttpMethod.GET.equals(method)
                        &&
                        rotaPublicaDeLeilao(path)
        ) {

            return chain.filter(
                    limparHeadersInternos(
                            exchange
                    )
            );
        }


        /*
         * A PARTIR DAQUI:
         * usuário precisa estar autenticado.
         */
        HttpCookie cookie =
                exchange
                        .getRequest()
                        .getCookies()
                        .getFirst(
                                "AUTH_TOKEN"
                        );

        if (cookie == null) {

            return negar(
                    exchange,
                    HttpStatus.UNAUTHORIZED
            );
        }


        try {

            JwtDados dados =
                    validarToken(
                            cookie.getValue()
                    );

            String usuarioId =
                    dados.usuarioId();

            String role =
                    dados.role();


            /*
             * ROTAS EXCLUSIVAS DE ADM.
             */
            if (
                    precisaSerAdm(
                            path,
                            method
                    )
                            &&
                            !"ADM".equals(role)
            ) {

                return negar(
                        exchange,
                        HttpStatus.FORBIDDEN
                );
            }


            /*
             * Remove headers possivelmente enviados
             * pelo navegador e cria headers confiáveis
             * com os dados do JWT validado.
             */
            ServerWebExchange novoExchange =
                    exchange
                            .mutate()
                            .request(
                                    exchange
                                            .getRequest()
                                            .mutate()
                                            .headers(
                                                    headers -> {

                                                        headers.remove(
                                                                "X-User-Id"
                                                        );

                                                        headers.remove(
                                                                "X-User-Role"
                                                        );

                                                        headers.add(
                                                                "X-User-Id",
                                                                usuarioId
                                                        );

                                                        headers.add(
                                                                "X-User-Role",
                                                                role
                                                        );
                                                    }
                                            )
                                            .build()
                            )
                            .build();


            return chain.filter(
                    novoExchange
            );

        } catch (Exception e) {

            return negar(
                    exchange,
                    HttpStatus.UNAUTHORIZED
            );
        }
    }


    /*
     * VALIDA O JWT HS256 SEM DEPENDER
     * DE REFLECTION DO JJWT.
     */
    private JwtDados validarToken(
            String token
    ) throws Exception {

        String[] partes =
                token.split(
                        "\\.",
                        -1
                );

        if (partes.length != 3) {

            throw new IllegalArgumentException(
                    "JWT inválido"
            );
        }


        String headerJson =
                new String(
                        Base64
                                .getUrlDecoder()
                                .decode(
                                        partes[0]
                                ),
                        StandardCharsets.UTF_8
                );


        if (
                !ALG_PATTERN
                        .matcher(headerJson)
                        .find()
        ) {

            throw new IllegalArgumentException(
                    "Algoritmo JWT inválido"
            );
        }


        String conteudo =
                partes[0]
                        + "."
                        + partes[1];


        byte[] assinaturaEsperada =
                gerarAssinatura(
                        conteudo
                );


        byte[] assinaturaRecebida =
                Base64
                        .getUrlDecoder()
                        .decode(
                                partes[2]
                        );


        if (
                !MessageDigest.isEqual(
                        assinaturaEsperada,
                        assinaturaRecebida
                )
        ) {

            throw new IllegalArgumentException(
                    "Assinatura JWT inválida"
            );
        }


        String payloadJson =
                new String(
                        Base64
                                .getUrlDecoder()
                                .decode(
                                        partes[1]
                                ),
                        StandardCharsets.UTF_8
                );


        String usuarioId =
                extrairTexto(
                        payloadJson,
                        SUB_PATTERN
                );


        String role =
                extrairTexto(
                        payloadJson,
                        ROLE_PATTERN
                );


        long expiracao =
                extrairNumero(
                        payloadJson,
                        EXP_PATTERN
                );


        long agora =
                Instant
                        .now()
                        .getEpochSecond();


        if (agora >= expiracao) {

            throw new IllegalArgumentException(
                    "JWT expirado"
            );
        }


        return new JwtDados(
                usuarioId,
                role
        );
    }


    private byte[] gerarAssinatura(
            String conteudo
    ) throws Exception {

        Mac mac =
                Mac.getInstance(
                        "HmacSHA256"
                );

        SecretKeySpec chave =
                new SecretKeySpec(
                        secret.getBytes(
                                StandardCharsets.UTF_8
                        ),
                        "HmacSHA256"
                );

        mac.init(chave);

        return mac.doFinal(
                conteudo.getBytes(
                        StandardCharsets.UTF_8
                )
        );
    }


    private String extrairTexto(
            String json,
            Pattern pattern
    ) {

        Matcher matcher =
                pattern.matcher(
                        json
                );

        if (!matcher.find()) {

            throw new IllegalArgumentException(
                    "Claim JWT ausente"
            );
        }

        return matcher.group(1);
    }


    private long extrairNumero(
            String json,
            Pattern pattern
    ) {

        Matcher matcher =
                pattern.matcher(
                        json
                );

        if (!matcher.find()) {

            throw new IllegalArgumentException(
                    "Claim JWT ausente"
            );
        }

        return Long.parseLong(
                matcher.group(1)
        );
    }


    private boolean rotaPublicaDeLeilao(
            String path
    ) {

        if (
                !path.startsWith(
                        "/api/leiloes"
                )
        ) {

            return false;
        }

        return !path.contains(
                "/lances"
        );
    }


    private boolean precisaSerAdm(
            String path,
            HttpMethod method
    ) {

        if (
                path.startsWith(
                        "/api/relatorios"
                )
        ) {

            return true;
        }


        if (
                path.startsWith(
                        "/api/auth/usuarios"
                )
        ) {

            return true;
        }


        if (
                path.startsWith(
                        "/api/leiloes"
                )
                        &&
                        !path.contains(
                                "/lances"
                        )
        ) {

            return HttpMethod.POST.equals(method)
                    ||
                    HttpMethod.PUT.equals(method)
                    ||
                    HttpMethod.DELETE.equals(method);
        }


        return false;
    }


    private ServerWebExchange limparHeadersInternos(
            ServerWebExchange exchange
    ) {

        return exchange
                .mutate()
                .request(
                        exchange
                                .getRequest()
                                .mutate()
                                .headers(
                                        headers -> {

                                            headers.remove(
                                                    "X-User-Id"
                                            );

                                            headers.remove(
                                                    "X-User-Role"
                                            );
                                        }
                                )
                                .build()
                )
                .build();
    }


    private Mono<Void> negar(
            ServerWebExchange exchange,
            HttpStatus status
    ) {

        exchange
                .getResponse()
                .setStatusCode(
                        status
                );

        return exchange
                .getResponse()
                .setComplete();
    }


    @Override
    public int getOrder() {

        return -1;
    }


    private record JwtDados(
            String usuarioId,
            String role
    ) {
    }
}