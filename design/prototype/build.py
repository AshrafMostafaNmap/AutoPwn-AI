import sys, re, json, datetime, os, glob
sys.path.insert(0, 'src')
import logo
rd = lambda f: open('src/' + f, encoding='utf-8').read()
IC = dict(plus='M12 5v14M5 12h14', down='M7 10l5 5 5-5', right='M9 6l6 6-6 6', up='M12 19V5M6 11l6-6 6 6', panel='M4 5h16v14H4zM15 5v14',
          check='M5 12.5l4.5 4.5L19 7.5', x='M6 6l12 12M18 6L6 18', menu='M4 7h16M4 12h16M4 17h16', dots='M5 12h.01M12 12h.01M19 12h.01', updown='M8 10l4-4 4 4M8 14l4 4 4-4')
SZ = dict(down=14, updown=16, right=16, check=17, up=17)

def icon(m):
    n = m.group(1); z = SZ.get(n, 18); sw = '2.6' if n == 'dots' else '1.8' if n in ('check', 'up') else '1.6'
    return f'<svg width="{z}" height="{z}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="{sw}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" style="flex:none"><path d="{IC[n]}"></path></svg>'

def fill(html):
    html = html.replace('@@COMPOSER@@', rd('composer.html'))
    for k, v in {'ANIM4': logo.animated(4), 'LOCK2': logo.lockup(2), 'MARK5': logo.animated(5, False), 'LOAD': logo.loader(1.25)}.items():
        html = html.replace(f'@@{k}@@', v)
    html = re.sub(r'@i\((\w+)\)', icon, html)
    assert '@@' not in html
    return html

FONT = '<link href="https://fonts.googleapis.com/css2?family=Geist:wght@400;500;600&family=Geist+Mono:wght@400;500&display=swap" rel="stylesheet">'

def doc(title, css, body, js, props):
    return f'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{title}</title>
<script src="./support.js"></script>
</head>
<body>
<x-dc>
<helmet>
{FONT}
<style>
{css}
</style>
</helmet>
{body}
</x-dc>
<script type="text/x-dc" data-dc-script data-props='{json.dumps(props)}'>
{js}
</script>
</body>
</html>
'''

SCR = ['home', 'ask', 'recon', 'plan', 'running', 'approval', 'done', 'findings', 'finding', 'scans', 'approvals', 'overview', 'models', 'login']
CSS = logo.CSS + '\n' + rd('app.css')

def app(title, screen, role, dark):
    js = rd('app.js').replace('__SCREEN__', screen).replace('__ROLE__', role).replace('__DARK__', str(dark).lower())
    P = {'screen': {'editor': 'enum', 'options': SCR, 'default': screen}, 'role': {'editor': 'enum', 'options': ['student', 'supervisor', 'admin', 'viewer'], 'default': role},
         'dark': {'editor': 'boolean', 'default': dark}, '$preview': {'width': 1440, 'height': 900}}
    return doc(title, CSS, fill(rd('app.html')), js, P)

B = [('Main', 'New session', 'home', 'supervisor', False), ('Ask', 'Session, the agent asks', 'ask', 'student', False), ('Recon', 'Session, scan before planning', 'recon', 'student', False), ('Plan', 'Session, plan ready', 'plan', 'student', False), ('Running', 'Session, running', 'running', 'student', False),
     ('Approval', 'Session, needs approval', 'approval', 'supervisor', False), ('Done', 'Session, finished', 'done', 'student', False), ('Dark', 'Session, dark theme', 'running', 'student', True),
     ('Findings', 'Findings', 'finding', 'supervisor', False), ('Approvals', 'Approvals', 'approvals', 'supervisor', False), ('Scans', 'Scans', 'scans', 'supervisor', False),
     ('Overview', 'Overview', 'overview', 'supervisor', False), ('Models', 'Models', 'models', 'admin', False), ('Login', 'Sign in', 'login', 'supervisor', False)]
os.makedirs('project', exist_ok=True)
for f in glob.glob('project/*'):
    os.remove(f)
boards, order = {}, []
for i, (f, t, s, r, d) in enumerate(B):
    open(f'project/{f}.dc.html', 'w', encoding='utf-8', newline='\n').write(app(t, s, r, d))
    boards[f + '.dc.html'] = {'x': (i % 3) * 1540, 'y': (i // 3) * 1000, 'w': 1440, 'h': 900, 'expand': 'fill', 'is_interactive': True}
    order.append(f + '.dc.html')
if os.path.exists('src/brand.py'):
    import brand
    open('project/Logo.dc.html', 'w', encoding='utf-8', newline='\n').write(doc('Logo', CSS + '\n' + brand.CSS, brand.HTML, brand.JS, {'$preview': {'width': 1440, 'height': brand.H}}))
    boards['Logo.dc.html'] = {'x': 0, 'y': 4000, 'w': 1440, 'h': brand.H, 'expand': 'fill', 'is_interactive': True}
    order.append('Logo.dc.html')
json.dump({'v': 3, 'createdOnFiles': {'v': 1, 'at': datetime.datetime.now(datetime.UTC).strftime('%Y-%m-%dT%H:%M:%SZ')}, 'title': 'AutoPwn workspace design',
           'launch': {'view': 'canvas'}, 'pages': [], 'boards': boards, 'order': order, 'notes': {}, 'designSystems': []}, open('project/canvas.json', 'w'), indent=1)
print({os.path.basename(f): os.path.getsize(f) for f in glob.glob('project/*')})
