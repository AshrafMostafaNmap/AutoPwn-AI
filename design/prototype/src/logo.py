# One pixel grid for the whole identity: mark is 15x13 cells (unchanged from logo-06), wordmark is 5 cells high.
import pathlib, re
S=(pathlib.Path(__file__).resolve().parents[2]/'logo/archive/logo-06-bit-scope-lockup.svg').read_text(encoding='utf-8')
P=re.findall(r'<path d="([^"]+)"',S)[:2]
FR,BUG=[sorted({((int(a)-8)//16,(int(b)-24)//16) for a,b in re.findall(r'M(\d+) (\d+)h16',p)},key=lambda c:(c[1],c[0])) for p in P]
G={'A':['.###.','##.##','#####','##.##','##.##'],'U':['##.##','##.##','##.##','##.##','.###.'],'T':['######','..##..','..##..','..##..','..##..'],
'O':['.###.','##.##','##.##','##.##','.###.'],'P':['####.','##.##','####.','##...','##...'],'W':['##...##','##.#.##','##.#.##','#######','.##.##.'],'N':['##..##','###.##','######','##.###','##..##']}
def runs(cells):
    rows={}
    for x,y in cells: rows.setdefault(y,[]).append(x)
    out=[]
    for y,xs in sorted(rows.items()):
        xs.sort(); s=p=xs[0]
        for x in xs[1:]+[None]:
            if x!=(p+1): out.append((s,y,p-s+1)); s=x
            p=x
    return out
def path(cells): return ''.join(f'M{x} {y}h{w}v1h-{w}z' for x,y,w in runs(cells))
def word(x0,y0):
    out=[];x=x0
    for ch in 'AUTOPWN':
        g=G[ch]; out.append((ch,[(x+i,y0+r) for r,l in enumerate(g) for i,c in enumerate(l) if c=='#'],x,len(g[0]))); x+=len(g[0])+1
    return out,x-1
W,WEND=word(18,4)          # 3 cells after the mark, vertically centred on 13
L=[c for c in FR if c[0]<7]; R=[c for c in FR if c[0]>=7]
TX,AC='var(--tx)','var(--brand)'
def mark(px,cls='',label=''):
    a=f'role="img" aria-label="{label}"' if label else 'aria-hidden="true"'
    return f'<svg class="{cls}" viewBox="0 0 15 13" width="{15*px:g}" height="{13*px:g}" shape-rendering="crispEdges" {a}><path d="{path(FR)}" fill="{TX}"></path><path d="{path(BUG)}" fill="{AC}"></path></svg>'
def lockup(px,tx=TX,ac=AC):
    au=sum([c for ch,c,_,_ in W[:4]],[]); pw=sum([c for ch,c,_,_ in W[4:]],[])
    return f'<svg viewBox="0 0 {WEND} 13" width="{WEND*px:g}" height="{13*px:g}" shape-rendering="crispEdges" role="img" aria-label="AutoPwn"><path d="{path(FR+au)}" fill="{tx}"></path><path d="{path(BUG+pw)}" fill="{ac}"></path></svg>'
def loader(px):
    rows={}
    for c in BUG: rows.setdefault(c[1],[]).append(c)
    g=''.join(f'<path class="lr" style="animation-delay:{i*0.09:.2f}s" d="{path(cs)}"></path>' for i,(y,cs) in enumerate(sorted(rows.items())))
    return f'<svg class="ld" viewBox="-1 0 17 13" width="{17*px:g}" height="{13*px:g}" aria-hidden="true"><path class="lbl" d="{path(L)}" fill="{TX}"></path><path class="lbr" d="{path(R)}" fill="{TX}"></path><g fill="{AC}">{g}</g></svg>'
def animated(px,word_=True,cls=''):
    ant={(4,2),(10,2),(5,3),(9,3)}
    def rect(c):
        d=0.45+0.055*(abs(c[0]-7)+abs(c[1]-6.5)); return f'<rect class="px" x="{c[0]}" y="{c[1]}" width="1.02" height="1.02" style="animation-delay:{d:.2f}s"></rect>'
    # brackets open from the centre, bug assembles outwards, one scan pass, then the name is typed
    s=f'<path class="abl" d="{path(L)}" fill="{TX}"></path><path class="abr" d="{path(R)}" fill="{TX}"></path>'
    al=[c for c in BUG if c in ant and c[0]<7]; ar=[c for c in BUG if c in ant and c[0]>7]
    s+=f'<g fill="{AC}">'+''.join(rect(c) for c in BUG if c not in ant)+'<g class="an1">'+''.join(map(rect,al))+'</g><g class="an2">'+''.join(map(rect,ar))+'</g></g>'
    s+=f'<rect class="scan" x="2" y="0" width="11" height="1" fill="{AC}"></rect>'
    w=15
    if word_:
        w=WEND+2
        for i,(ch,cs,x,n) in enumerate(W): s+=f'<path class="ch" style="animation-delay:{1.35+i*0.1:.2f}s" d="{path(cs)}" fill="{TX if i<4 else AC}"></path>'
        s+=f'<rect class="cur" x="18" y="4" width="1" height="5" fill="{AC}"></rect>'
    return f'<svg class="al {cls}" viewBox="0 0 {w} 13" width="{w*px:g}" height="{13*px:g}" role="img" aria-label="AutoPwn">{s}</svg>'
xs=[0]+[x+n+1-18 for _,_,x,n in W]
KF='@keyframes cur{'+''.join(f'{i*100/7:.2f}%{{transform:translateX({x}px)}}' for i,x in enumerate(xs))+'}'
CSS=f'''.abl{{animation:obl .55s cubic-bezier(.2,.8,.2,1) both}}.abr{{animation:obr .55s cubic-bezier(.2,.8,.2,1) both}}
.px{{transform-box:fill-box;transform-origin:center;animation:pop .34s cubic-bezier(.2,1.5,.4,1) both}}.scan{{opacity:0;animation:scan .7s ease-in-out 1.05s 1}}.ch{{animation:ch .01s linear both}}.cur{{animation:curin .01s 1.3s both,cur .7s steps(1,end) 1.35s both,curb .5s steps(1) 2.05s 2 forwards}}
.an1,.an2{{transform-box:fill-box;transform-origin:100% 100%;animation:tw 7s ease-in-out 3s infinite}}.an2{{transform-origin:0 100%;animation-name:tw2}}
.lr{{animation:lr 1.35s ease-in-out infinite}}.lbl{{animation:lbl 1.35s ease-in-out infinite}}.lbr{{animation:lbr 1.35s ease-in-out infinite}}
@keyframes obl{{from{{transform:translateX(6px);opacity:0}}}}@keyframes obr{{from{{transform:translateX(-6px);opacity:0}}}}@keyframes pop{{from{{opacity:0;transform:scale(.2)}}}}@keyframes scan{{0%{{opacity:.9;transform:translateY(0)}}100%{{opacity:.2;transform:translateY(12px)}}}}@keyframes ch{{from{{opacity:0}}}}@keyframes curin{{from{{opacity:0}}to{{opacity:1}}}}@keyframes curb{{0%{{opacity:0}}50%{{opacity:1}}100%{{opacity:0}}}}
@keyframes tw{{0%,92%,100%{{transform:none}}94%{{transform:rotate(-16deg)}}97%{{transform:rotate(8deg)}}}}@keyframes tw2{{0%,92%,100%{{transform:none}}94%{{transform:rotate(16deg)}}97%{{transform:rotate(-8deg)}}}}
@keyframes lr{{0%,60%,100%{{opacity:.28}}20%{{opacity:1}}}}@keyframes lbl{{50%{{transform:translateX(-.8px)}}}}@keyframes lbr{{50%{{transform:translateX(.8px)}}}}
{KF}'''
