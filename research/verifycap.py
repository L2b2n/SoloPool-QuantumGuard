"""Variant search: minimum signature size subject to sign AND verify hash budgets."""
import sys, paramcalc as p
def search(n, q, target, max_sign, max_verify):
    best=None
    for h in range(max(q-8,8),70):
        for d in range(1,h+1):
            if h%d or h//d>16: continue
            for lw in (2,4,6,8):
                for a in range(4,21):
                    for k in range(4,60):
                        kg,sg,vf=p.costs(n,h,d,a,k,lw)
                        if sg>max_sign or vf>max_verify: continue
                        size=p.sig_size(n,h,d,a,k,lw)
                        if best and size>=best[0]: break
                        sec=-p.log2_forgery(q,h,a,k)
                        if sec<target: continue
                        best=(size,h,d,a,k,lw,round(sec,1),kg,sg,int(vf),round(p.btc_vbytes(size,2*n)))
                        break
    return best
for n,t in ((16,128),(32,256)):
    for q in (20,30):
        print(f"n={n} q_s=2^{q} verify<=3000:", search(n,q,t,3_000_000,3000))
