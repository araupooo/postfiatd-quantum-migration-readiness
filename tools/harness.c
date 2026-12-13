#define _POSIX_C_SOURCE 199309L
/* Deterministic benchmark + negative harness: ML-DSA, ML-KEM, hybrid.
   Hybrid signature = Ed25519 (OpenSSL) + ML-DSA-65, envelope v1:
     [0]=0x01 version [1]=0x03 both-required mask, then
     u32be ed_len, ed_sig, u32be mldsa_len, mldsa_sig.
   Hybrid KEM = X25519 (OpenSSL) + ML-KEM-768, combiner
     SHA256("hybrid-kem-v1" || ss_x25519 || ss_mlkem).
   Determinism: liboqs custom RNG = seeded xorshift64*; OpenSSL keys are
   derived from fixed seed bytes. Timings vary; all pass/fail outcomes and
   printed SHA-256 digests of keys/signatures/ciphertexts are reproducible.
   Exit 0 iff every check passes. */
#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t rng_state = 0x243F6A8885A308D3ULL;
static void det_rng(uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        rng_state ^= rng_state >> 12; rng_state ^= rng_state << 25; rng_state ^= rng_state >> 27;
        buf[i] = (uint8_t)((rng_state * 0x2545F4914F6CDD1DULL) >> 56);
    }
}
static void sha256_hex(const uint8_t *d, size_t n, char out[65]) {
    uint8_t h[32]; SHA256(d, n, h);
    for (int i = 0; i < 32; i++) sprintf(out + 2*i, "%02x", h[i]); out[64] = 0;
}
static double now_s(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec+t.tv_nsec/1e9; }
static int fails = 0, checks = 0;
static void check(const char *name, int ok){ checks++; if(!ok) fails++; printf("CHECK %-52s %s\n", name, ok?"PASS":"FAIL"); }
static const uint8_t MSG[] = "postfiatd quantum migration readiness harness v1";
#define MSGLEN (sizeof(MSG)-1)

static void bench_sig(const char *name, int iters){
    OQS_SIG *s = OQS_SIG_new(name); if(!s){check(name,0);return;}
    uint8_t *pk=malloc(s->length_public_key),*sk=malloc(s->length_secret_key),*sig=malloc(s->length_signature);
    size_t sl=0; double t0,t1,t2,t3;
    t0=now_s(); for(int i=0;i<iters;i++) OQS_SIG_keypair(s,pk,sk); t1=now_s();
    for(int i=0;i<iters;i++) OQS_SIG_sign(s,sig,&sl,MSG,MSGLEN,sk); t2=now_s();
    int ok=1; for(int i=0;i<iters;i++) ok &= (OQS_SIG_verify(s,MSG,MSGLEN,sig,sl,pk)==OQS_SUCCESS); t3=now_s();
    char h[65]; sha256_hex(sig,sl,h);
    printf("BENCH sig %-12s pk=%zu sk=%zu sig=%zu iters=%d keygen_us=%.1f sign_us=%.1f verify_us=%.1f sig_sha256=%s\n",
        name,s->length_public_key,s->length_secret_key,sl,iters,(t1-t0)/iters*1e6,(t2-t1)/iters*1e6,(t3-t2)/iters*1e6,h);
    check(name, ok);
    /* negatives on final keypair */
    uint8_t *bad=malloc(sl); memcpy(bad,sig,sl); bad[0]^=1;
    char n[96];
    snprintf(n,sizeof n,"%s tampered-signature rejected",name);
    check(n, OQS_SIG_verify(s,MSG,MSGLEN,bad,sl,pk)!=OQS_SUCCESS);
    uint8_t *pk2=malloc(s->length_public_key),*sk2=malloc(s->length_secret_key);
    OQS_SIG_keypair(s,pk2,sk2);
    snprintf(n,sizeof n,"%s wrong-key rejected",name);
    check(n, OQS_SIG_verify(s,MSG,MSGLEN,sig,sl,pk2)!=OQS_SUCCESS);
    snprintf(n,sizeof n,"%s tampered-message rejected",name);
    uint8_t m2[sizeof(MSG)]; memcpy(m2,MSG,MSGLEN); m2[0]^=1;
    check(n, OQS_SIG_verify(s,m2,MSGLEN,sig,sl,pk)!=OQS_SUCCESS);
    snprintf(n,sizeof n,"%s truncated-signature rejected",name);
    check(n, OQS_SIG_verify(s,MSG,MSGLEN,sig,sl-1,pk)!=OQS_SUCCESS);
    snprintf(n,sizeof n,"%s zero-signature rejected",name);
    memset(bad,0,sl); check(n, OQS_SIG_verify(s,MSG,MSGLEN,bad,sl,pk)!=OQS_SUCCESS);
    free(pk);free(sk);free(sig);free(bad);free(pk2);free(sk2); OQS_SIG_free(s);
}
static void bench_kem(const char *name, int iters){
    OQS_KEM *k = OQS_KEM_new(name); if(!k){check(name,0);return;}
    uint8_t *pk=malloc(k->length_public_key),*sk=malloc(k->length_secret_key),
            *ct=malloc(k->length_ciphertext),*ss1=malloc(k->length_shared_secret),*ss2=malloc(k->length_shared_secret);
    double t0,t1,t2,t3;
    t0=now_s(); for(int i=0;i<iters;i++) OQS_KEM_keypair(k,pk,sk); t1=now_s();
    for(int i=0;i<iters;i++) OQS_KEM_encaps(k,ct,ss1,pk); t2=now_s();
    for(int i=0;i<iters;i++) OQS_KEM_decaps(k,ss2,ct,sk); t3=now_s();
    char h[65]; sha256_hex(ct,k->length_ciphertext,h);
    printf("BENCH kem %-12s pk=%zu sk=%zu ct=%zu ss=%zu iters=%d keygen_us=%.1f encaps_us=%.1f decaps_us=%.1f ct_sha256=%s\n",
        name,k->length_public_key,k->length_secret_key,k->length_ciphertext,k->length_shared_secret,iters,
        (t1-t0)/iters*1e6,(t2-t1)/iters*1e6,(t3-t2)/iters*1e6,h);
    char n[96];
    snprintf(n,sizeof n,"%s shared-secret agreement",name);
    check(n, memcmp(ss1,ss2,k->length_shared_secret)==0);
    /* implicit rejection: tampered ct / wrong sk must not reproduce ss1 */
    uint8_t *ctb=malloc(k->length_ciphertext),*ssb=malloc(k->length_shared_secret);
    memcpy(ctb,ct,k->length_ciphertext); ctb[0]^=1;
    OQS_KEM_decaps(k,ssb,ctb,sk);
    snprintf(n,sizeof n,"%s tampered-ciphertext implicit rejection",name);
    check(n, memcmp(ss1,ssb,k->length_shared_secret)!=0);
    uint8_t *pk2=malloc(k->length_public_key),*sk2=malloc(k->length_secret_key);
    OQS_KEM_keypair(k,pk2,sk2); OQS_KEM_decaps(k,ssb,ct,sk2);
    snprintf(n,sizeof n,"%s wrong-key implicit rejection",name);
    check(n, memcmp(ss1,ssb,k->length_shared_secret)!=0);
    memset(ctb,0,k->length_ciphertext); OQS_KEM_decaps(k,ssb,ctb,sk);
    snprintf(n,sizeof n,"%s zero-ciphertext implicit rejection",name);
    check(n, memcmp(ss1,ssb,k->length_shared_secret)!=0);
    free(pk);free(sk);free(ct);free(ss1);free(ss2);free(ctb);free(ssb);free(pk2);free(sk2); OQS_KEM_free(k);
}

/* ---- hybrid signature envelope ---- */
static EVP_PKEY *ed_key(const uint8_t seed[32]){
    return EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,NULL,seed,32);
}
static int hybrid_verify(const uint8_t *env,size_t envlen,EVP_PKEY *edpk,
                         const uint8_t *mpk,OQS_SIG *ms){
    if(envlen<10||env[0]!=0x01||env[1]!=0x03) return 0; /* version+mask pinned: downgrade rejected */
    uint32_t el=(env[2]<<24)|(env[3]<<16)|(env[4]<<8)|env[5];
    if(el!=64||10u+el>envlen) return 0;
    const uint8_t *esig=env+6; const uint8_t *lp=env+6+el;
    uint32_t ml=(lp[0]<<24)|(lp[1]<<16)|(lp[2]<<8)|lp[3];
    if(6u+el+4u+ml!=envlen) return 0; /* exact length: truncation/extension rejected */
    EVP_MD_CTX *c=EVP_MD_CTX_new(); size_t dummy=0;
    int ok = EVP_DigestVerifyInit(c,NULL,NULL,NULL,edpk)==1 &&
             EVP_DigestVerify(c,esig,el,MSG,MSGLEN)==1;
    EVP_MD_CTX_free(c); (void)dummy;
    if(!ok) return 0;
    return OQS_SIG_verify(ms,MSG,MSGLEN,lp+4,ml,mpk)==OQS_SUCCESS;
}
static void hybrid_sig(void){
    uint8_t seed[32]; for(int i=0;i<32;i++) seed[i]=(uint8_t)(0xA0+i);
    EVP_PKEY *ed=ed_key(seed);
    OQS_SIG *ms=OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    uint8_t *mpk=malloc(ms->length_public_key),*msk=malloc(ms->length_secret_key),*msig=malloc(ms->length_signature);
    OQS_SIG_keypair(ms,mpk,msk); size_t msl=0; OQS_SIG_sign(ms,msig,&msl,MSG,MSGLEN,msk);
    EVP_MD_CTX *c=EVP_MD_CTX_new(); uint8_t esig[64]; size_t esl=64;
    EVP_DigestSignInit(c,NULL,NULL,NULL,ed); EVP_DigestSign(c,esig,&esl,MSG,MSGLEN); EVP_MD_CTX_free(c);
    size_t envlen=6+64+4+msl; uint8_t *env=malloc(envlen);
    env[0]=1; env[1]=3; env[2]=0;env[3]=0;env[4]=0;env[5]=64;
    memcpy(env+6,esig,64); uint8_t *lp=env+70;
    lp[0]=msl>>24;lp[1]=msl>>16;lp[2]=msl>>8;lp[3]=msl; memcpy(lp+4,msig,msl);
    char h[65]; sha256_hex(env,envlen,h);
    printf("HYBRID sig envelope_bytes=%zu legacy_ed25519_sig=64 overhead_vs_legacy=%.1fx envelope_sha256=%s\n",
        envlen,(double)envlen/64.0,h);
    check("hybrid-sig valid envelope accepted", hybrid_verify(env,envlen,ed,mpk,ms));
    uint8_t *b=malloc(envlen);
    memcpy(b,env,envlen); b[6]^=1; check("hybrid-sig tampered classical part rejected",!hybrid_verify(b,envlen,ed,mpk,ms));
    memcpy(b,env,envlen); b[envlen-1]^=1; check("hybrid-sig tampered PQ part rejected",!hybrid_verify(b,envlen,ed,mpk,ms));
    memcpy(b,env,envlen); b[1]=0x01; check("hybrid-sig downgrade mask classical-only rejected",!hybrid_verify(b,envlen,ed,mpk,ms));
    memcpy(b,env,envlen); b[1]=0x02; check("hybrid-sig downgrade mask PQ-only rejected",!hybrid_verify(b,envlen,ed,mpk,ms));
    memcpy(b,env,envlen); b[0]=0x00; check("hybrid-sig legacy version byte rejected",!hybrid_verify(b,envlen,ed,mpk,ms));
    check("hybrid-sig truncated envelope rejected",!hybrid_verify(env,envlen-1,ed,mpk,ms));
    check("hybrid-sig legacy-only 64B signature rejected (compat gate)",!hybrid_verify(esig,64,ed,mpk,ms));
    memcpy(b,env,envlen); b[5]=63; check("hybrid-sig malformed length field rejected",!hybrid_verify(b,envlen,ed,mpk,ms));
    free(b);free(env);free(mpk);free(msk);free(msig);OQS_SIG_free(ms);EVP_PKEY_free(ed);
}
/* ---- hybrid KEM ---- */
static void combine(const uint8_t *a,const uint8_t *b,uint8_t out[32]){
    SHA256_CTX c; SHA256_Init(&c); SHA256_Update(&c,"hybrid-kem-v1",13);
    SHA256_Update(&c,a,32); SHA256_Update(&c,b,32); SHA256_Final(out,&c);
}
static void hybrid_kem(void){
    uint8_t s1[32],s2[32]; for(int i=0;i<32;i++){s1[i]=(uint8_t)(0x10+i);s2[i]=(uint8_t)(0x60+i);}
    EVP_PKEY *a=EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519,NULL,s1,32);
    EVP_PKEY *b=EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519,NULL,s2,32);
    uint8_t apub[32],bpub[32]; size_t l=32;
    EVP_PKEY_get_raw_public_key(a,apub,&l); l=32; EVP_PKEY_get_raw_public_key(b,bpub,&l);
    /* derive both directions via peer pubkeys */
    EVP_PKEY *apeer=EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519,NULL,bpub,32);
    EVP_PKEY *bpeer=EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519,NULL,apub,32);
    uint8_t xa[32],xb[32]; size_t xl=32;
    EVP_PKEY_CTX *ctx=EVP_PKEY_CTX_new(a,NULL); EVP_PKEY_derive_init(ctx); EVP_PKEY_derive_set_peer(ctx,apeer); EVP_PKEY_derive(ctx,xa,&xl); EVP_PKEY_CTX_free(ctx);
    xl=32; ctx=EVP_PKEY_CTX_new(b,NULL); EVP_PKEY_derive_init(ctx); EVP_PKEY_derive_set_peer(ctx,bpeer); EVP_PKEY_derive(ctx,xb,&xl); EVP_PKEY_CTX_free(ctx);
    OQS_KEM *k=OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    uint8_t *pk=malloc(k->length_public_key),*sk=malloc(k->length_secret_key),
            *ct=malloc(k->length_ciphertext),*ss1=malloc(32),*ss2=malloc(32);
    OQS_KEM_keypair(k,pk,sk); OQS_KEM_encaps(k,ct,ss1,pk); OQS_KEM_decaps(k,ss2,ct,sk);
    uint8_t ca[32],cb[32]; combine(xa,ss1,ca); combine(xb,ss2,cb);
    char h[65]; sha256_hex(ca,32,h);
    printf("HYBRID kem x25519_pub=32 mlkem768_pk=%zu ct=%zu combined_ss_sha256=%s\n",k->length_public_key,k->length_ciphertext,h);
    check("hybrid-kem combined secret agreement", memcmp(ca,cb,32)==0);
    uint8_t zero[32]={0},cc[32]; combine(zero,ss1,cc);
    check("hybrid-kem classical part contributes (zeroing changes secret)", memcmp(ca,cc,32)!=0);
    combine(xa,zero,cc);
    check("hybrid-kem PQ part contributes (zeroing changes secret)", memcmp(ca,cc,32)!=0);
    uint8_t *ctb=malloc(k->length_ciphertext),*ssb=malloc(32);
    memcpy(ctb,ct,k->length_ciphertext); ctb[0]^=1; OQS_KEM_decaps(k,ssb,ctb,sk); combine(xb,ssb,cc);
    check("hybrid-kem tampered PQ ciphertext changes secret", memcmp(ca,cc,32)!=0);
    free(pk);free(sk);free(ct);free(ss1);free(ss2);free(ctb);free(ssb);OQS_KEM_free(k);
    EVP_PKEY_free(a);EVP_PKEY_free(b);EVP_PKEY_free(apeer);EVP_PKEY_free(bpeer);
}
int main(void){
    OQS_init(); OQS_randombytes_custom_algorithm(det_rng);
    printf("liboqs_version=%s\n", OQS_version());
    printf("openssl_version=%s\n", OpenSSL_version(0));
    printf("deterministic_rng=xorshift64star seed=0x243F6A8885A308D3\n");
    bench_sig(OQS_SIG_alg_ml_dsa_44,200);
    bench_sig(OQS_SIG_alg_ml_dsa_65,200);
    bench_sig(OQS_SIG_alg_ml_dsa_87,100);
    bench_kem(OQS_KEM_alg_ml_kem_512,500);
    bench_kem(OQS_KEM_alg_ml_kem_768,500);
    bench_kem(OQS_KEM_alg_ml_kem_1024,200);
    hybrid_sig(); hybrid_kem();
    printf("RESULT checks=%d fails=%d %s\n",checks,fails,fails?"FAIL":"ALL PASS");
    return fails?1:0;
}
