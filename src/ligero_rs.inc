/* A band commits one ordered slice of every column. Its directory
   contains N salted digests. Commit the ordered list of band roots. */
static size_t view(unsigned slot) {
  return p.opening+(size_t)slot*(48+32*p.size.rows);
}
static Hash matrix(void) {
  K384 h=begin(MATRIX,p.bands);
  k384_update(&h,p.ctx.b,48);
  for (unsigned i=0;i<p.bands;i++) {
    Hash a=digest(BAND,i,p.ctx,p.in+p.directory+i*N*48,N*48);
    k384_update(&h,a.b,48);
  }
  return finish(&h);
}
static void column(unsigned j,const B *word,unsigned slot) {
  unsigned i=p.rows/T7_BAND, index=i*N+j;
  K384 *s=&p.column[j];
  if (!(p.rows%T7_BAND)) {
    Hash salt=p.pass==L_COMMIT?digest(SALT,j,p.key,NULL,0):p.salt[slot];
    *s=begin(COLUMN,index);
    k384_update(s,p.ctx.b,48);
    k384_update(s,salt.b,48);
  }
  k384_update(s,word,32);
  if (p.rows+1==p.size.rows || (p.rows+1)%T7_BAND==0) {
    Hash h=finish(s);
    size_t at=p.directory+48*index;
    if (p.pass==L_COMMIT) memcpy(p.out+at,h.b,48);
    else if (memcmp(p.in+at,h.b,48)) reject();
  }
}
/* During verification only the q authenticated evaluations are present.
   Index them by slot. During response construction use consecutive nodes. */
static unsigned width(void) { return p.pass==L_VERIFY?p.q:2*p.d+1; }
static unsigned node(unsigned i) { return p.pass==L_VERIFY?p.points[i]:i; }
static int checking(void) { return p.pass==L_VERIFY || p.pass==L_ANSWER; }

static void row(Fp *f) {
  if (p.error || p.rows>=p.size.rows) { reject(); return; }
  if (p.pass==L_VERIFY) {
    for (unsigned i=0;i<p.q;i++) {
      const B *b=p.in+view(i)+48+32*p.rows;
      if (!fp_decode(f+i,b)) { reject(); return; }
      column(p.points[i]-FIRST,b,i);
    }
  } else {
    for (unsigned i=K;i<=p.d;i++) f[i]=random_field();
    extend(f,p.d,p.pass==L_ANSWER?width():GRID);
    if (p.pass==L_COMMIT) {
      B b[32];
      for (unsigned j=0;j<N;j++) {
        fp_encode(b,f[FIRST+j]);
        column(j,b,0);
      }
    } else if (p.pass==L_OPEN) {
      for (unsigned i=0;i<p.q;i++)
        fp_encode(p.out+view(i)+48+32*p.rows,f[p.points[i]]);
    }
  }
  if (checking()) {
    unsigned n=p.pass==L_VERIFY?p.q:p.d+1;
    for (unsigned i=0;i<n;i++) {
      Fp *v=p.observed.code+i;
      *v=add(mont(*v,p.rho),f[i]);
    }
  }
  p.rows++;
}
static void group(unsigned g) {
  if (p.error) return;
  Fp lambda[ROLES][GRID];
  for (unsigned a=0;a<ROLES;a++) {
    row(p.block[a]);
    if (p.error) return;
  }
  if (!checking()) return;
  /* Each affine weight has degree < K, with one value per gate.
     Padded inputs are wired to zero, so their output must be zero. */
  for (unsigned j=0;j<K;j++) {
    for (unsigned a=0;a<W;a++) {
      lambda[a][j]=p.wire_power;
      p.wire_power=mont(p.wire_power,p.alpha);
    }
    unsigned id=g*K+j+1;
    lambda[W][j]=id<=p.size.gates?p.weight[id]:zero;
  }
  for (unsigned a=0;a<ROLES;a++)
    extend(lambda[a],K-1,p.pass==L_VERIFY?GRID:width());
  for (unsigned i=0;i<width();i++) {
    unsigned t=node(i);
    Fp l=p.observed.linear[i];
    for (unsigned a=0;a<ROLES;a++)
      l=add(l,mul(lambda[a][t],p.block[a][i]));
    p.observed.linear[i]=l;
    Fp ax=mul(p.block[A][i],sub(p.block[X][i],p.block[Y][i]));
    Fp residual=add(ax,sub(p.block[Y][i],p.block[W][i]));
    p.observed.quad[i]=add(mont(p.observed.quad[i],p.beta),residual);
  }
}
/* LOW has zero sum on the data nodes. Its fresh challenge prevents a
   false sum from being chosen to cancel an incorrect wiring identity.
   HIGH and both QUAD rows hide multiples of the vanishing polynomial.
   The final random row hides the degree test. */
static void masks(void) {
  Fp f[MASK_ROWS][GRID];
  for (unsigned a=0;a<MASK_ROWS && !p.error;a++) {
    if (p.pass!=L_VERIFY) {
      Fp s=zero;
      for (unsigned i=0;i<K;i++) {
        f[a][i]=a==LOW && i==K-1?sub(zero,s):random_field();
        s=add(s,f[a][i]);
      }
    }
    row(f[a]);
  }
  if (p.rows!=p.size.rows) reject();
  if (p.error || !checking()) return;
  for (unsigned i=0;i<width();i++) {
    unsigned t=node(i);
    Fp l=add(mont(f[LOW][i],p.delta),mont(f[HIGH][i],p.z[t]));
    Fp q=add(f[QUAD0][i],mont(f[QUAD1][i],p.quad_factor[t]));
    p.observed.linear[i]=add(p.observed.linear[i],l);
    p.observed.quad[i]=add(p.observed.quad[i],mont(q,p.z[t]));
  }
}
static void tableau(unsigned pass,const Raw *r) {
  if (pass==L_VERIFY) {
    p.pass=pass;
    p.rows=0;
    p.wire_power=one;
    for (unsigned i=0;i<p.groups && !p.error;i++) group(i);
  } else circuit(pass,r);
  if (!p.error) masks();
}
/* Transmit the three polynomials by their first degree+1 values. */
static void polynomial(Fp *values,const Fp *made,unsigned d,unsigned *offset) {
  for (unsigned i=0;i<=d;i++,*offset+=32) {
    if (p.out) fp_encode(p.out+*offset,made[i]);
    if (!fp_decode(values+i,p.in+*offset)) { reject(); return; }
  }
}
static int identities(void) {
  Fp sum=p.constant;
  for (unsigned i=0;i<K;i++) {
    sum=add(sum,p.check.linear[i]);
    if (!same(p.check.quad[i],zero)) return 0;
  }
  return same(sum,zero);
}
static int match_poly(const Fp *values,const Fp *observed,unsigned d) {
  Fp f[GRID];
  memcpy(f,values,(d+1)*sizeof *f);
  extend(f,d,GRID);
  for (unsigned i=0;i<p.q;i++) if (!same(observed[i],f[p.points[i]])) return 0;
  return 1;
}
static void protocol(const Raw *r,const B *seed) {
  if (p.out) {
    p.key=digest(KEY,0,p.ctx,seed,48);
    tableau(L_COMMIT,r);
    if (p.error) return;
  }
  p.root=matrix();
  if (p.out) memcpy(p.out+32,p.root.b,48);
  if (memcmp(p.root.b,p.in+32,48)) { reject(); return; }
  Hash coins=digest(COINS,0,p.ctx,p.root.b,48);
  Fp alpha=sample(WIRING,coins,0);
  p.alpha=scaled(alpha);
  p.beta=scaled(sample(PRODUCT,coins,0));
  p.rho=scaled(sample(CODE,coins,0));
  p.delta=scaled(sample(BLIND,coins,0));
  if (same(p.alpha,zero) || same(p.beta,zero) || same(p.rho,zero) ||
      same(p.delta,zero)) { reject(); return; }
  for (unsigned j=0;j<GRID;j++) {
    Fp z=one;
    for (unsigned i=0;i<K;i++) z=mul(z,sub(small(j),small(i)));
    p.z[j]=scaled(z);
    p.quad_factor[j]=scaled(p.q==1?one:small(j));
  }
  unsigned at=T7_PREFIX;
  if (p.out) {
    wiring(alpha);
    if (p.error) return;
    tableau(L_ANSWER,r);
    if (p.error) return;
  }
  polynomial(p.check.code,p.observed.code,p.d,&at);
  polynomial(p.check.linear,p.observed.linear,p.d+K,&at);
  polynomial(p.check.quad,p.observed.quad,2*p.d,&at);
  if (p.error || at!=p.directory) { reject(); return; }
  Hash pick=digest(QUERY,p.q,coins,p.in+T7_PREFIX,at-T7_PREFIX);
  unsigned found=0;
  for (unsigned i=0;i<48 && found<p.q;i++) {
    unsigned t=FIRST+(pick.b[i]&(N-1));
    if (found && t==p.points[0]) continue;
    p.points[found++]=t;
  }
  if (found!=p.q) { reject(); return; }
  for (unsigned i=0;i<p.q;i++) {
    if (p.out) {
      Hash salt=digest(SALT,p.points[i]-FIRST,p.key,NULL,0);
      memcpy(p.out+view(i),salt.b,48);
    }
    memcpy(p.salt[i].b,p.in+view(i),48);
  }
  if (!p.out) wiring(alpha);
  if (p.error || !identities()) { reject(); return; }
  if (p.out) {
    free(p.weight);
    p.weight=NULL;
    tableau(L_OPEN,r);
  }
  else {
    /* The verifier still needs the fan-out weights at its opened points. */
    tableau(L_VERIFY,NULL);
    if (p.error || !match_poly(p.check.code,p.observed.code,p.d) ||
        !match_poly(p.check.linear,p.observed.linear,p.d+K) ||
        !match_poly(p.check.quad,p.observed.quad,2*p.d)) reject();
  }
}
