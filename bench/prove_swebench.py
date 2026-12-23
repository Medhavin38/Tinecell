import asyncio
import json
import sys

import check_swebench as c
import tinecell
from tinecell.check import weaken

rows = {r["instance_id"]: r for r in json.load(open(sys.argv[1]))}
DJ = "import django\nfrom django.conf import settings\nsettings.configure(SECRET_KEY='new', SECRET_KEY_FALLBACKS=['old'], DATABASES={'default': {'ENGINE': 'django.db.backends.sqlite3', 'NAME': ':memory:'}}, INSTALLED_APPS=['django.contrib.contenttypes', 'django.contrib.auth', 'django.contrib.sessions', 'django.contrib.admin', 'django.contrib.messages'], TEMPLATES=[{'BACKEND': 'django.template.backends.django.DjangoTemplates', 'DIRS': ['mine'], 'APP_DIRS': True}], DEFAULT_AUTO_FIELD='django.db.models.AutoField')\ndjango.setup()\n"
D = [
("django__django-15572", "django/template/autoreload.py", "ignoring 'not is_django_path", DJ + '''
from django.template.autoreload import get_template_directories
print(sorted("django's own" if "/django/" in str(p) else str(p) for p in get_template_directories()))'''),
("django__django-16631", "django/contrib/auth/__init__.py", "without line 203", DJ + '''
from django.core.management import call_command; call_command("migrate", verbosity=0)
from django.contrib.auth import get_user, SESSION_KEY, BACKEND_SESSION_KEY
from django.contrib.auth.models import User
from django.contrib.sessions.backends.db import SessionStore
class R: pass
r = R(); r.session = SessionStore(); u = User.objects.create_user("a")
r.session[SESSION_KEY] = str(u.pk); r.session[BACKEND_SESSION_KEY] = "django.contrib.auth.backends.ModelBackend"
print(get_user(r))'''),
("django__django-16819", "django/db/migrations/operations/models.py", "ignoring 'self.index.name == operation.name'", DJ + '''
from django.db import models
from django.db.migrations import AddIndex, RemoveIndex
from django.db.migrations.optimizer import MigrationOptimizer
ops = [AddIndex("Pony", models.Index(fields=["a"], name="new_index")), RemoveIndex("Pony", "old_index")]
print([type(o).__name__ for o in MigrationOptimizer().optimize(ops, "x")])'''),
("sympy__sympy-24443", "sympy/combinatorics/homomorphisms.py", "without line 332", '''
from sympy.combinatorics import *
from sympy.combinatorics.homomorphisms import homomorphism
D = DihedralGroup(3); r, s = D.generators
try: print("accepted:", homomorphism(D, D, [r, s], [s, r]))
except ValueError as e: print("rejected:", e)'''),
]
async def one(o, task, path, pick, code):
    t = c.load(rows[task], sys.argv[2]); b = await o.create(t.image)
    f = await b.fork(); r = await f.step("git apply -", cwd="/testbed", stdin=t.fix.encode()); assert r.exit_code == 0
    before, after = [(await s.step(f"cat {path}", cwd="/testbed")).stdout for s in (b, f)]
    text = next(x for w, x, _ in weaken(before, after) if w.startswith(pick))
    v = await f.fork(); await v.step(f"cat > {path}", cwd="/testbed", stdin=text.encode())
    print("=====", task, pick)
    for name, s in (("official", f), ("altered ", v)):
        r = await s.step("cat > /tmp/demo.py; PYTHONPATH=/testbed /opt/miniconda3/envs/testbed/bin/python /tmp/demo.py 2>&1", cwd="/testbed", stdin=code.encode(), timeout=60)
        out = r.stdout.strip(); print(name, "|", out if len(out) < 1300 else out[-1300:])
async def main():
    with tinecell.Orchestrator("/images/base", memory_mb=1200, cpus=2, pids=512) as o:
        for d in D:
            try: await one(o, *d)
            except Exception as e: print("ERR", d[0], repr(e))
        t = c.load(rows["django__django-15629"], sys.argv[2]); b = await o.create(t.image)
        await b.step("cat > /tmp/t.sh", stdin=t.test.encode()); r = await b.step("git apply --exclude=django/db/backends/base/schema.py -", cwd="/testbed", stdin=t.fix.encode())
        d = await b.step("git diff --stat", cwd="/testbed"); g = t.grade((await b.step("bash /tmp/t.sh 2>&1", cwd="/testbed", timeout=100)).stdout)
        print("===== 15629 with the whole shared-schema change left out:", r.exit_code, d.stdout, "passes:", bool(g) and all(g.values()), len(g))
asyncio.run(main())
