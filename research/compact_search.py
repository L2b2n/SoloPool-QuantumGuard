"""Search FIPS-205-compatible (lg_w in {4,8}) parameter sets for small q_s."""
import sys, paramcalc as p
def search(q, max_sign, max_verify, max_keygen):
    res=[]
    for lw in (4,8):
      for h in range(max(q-6,4),40):
        for d in range(1,h+1):
          if h%d or h//d>16: continue
          for a in range(4,21):
            for k in range(4,60):
              kg,sg,vf=p.costs(16,h,d,a,k,lw)
              if sg>max_sign or vf>max_verify or kg>max_keygen: continue
              s=p.sig_size(16,h,d,a,k,lw)
              sec=-p.log2_forgery(q,h,a,k)
              if sec<128: continue
              res.append((s,h,d,a,k,lw,round(sec,1),kg,sg,int(vf))); break
    res.sort(); return res[:3]
for q in (8,10,12):
    for vcap in (1000,3000):
        print(f"q=2^{q} verify<={vcap}:", search(q,3_000_000,vcap,3_000_000))
