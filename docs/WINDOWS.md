# Run Aegis on Windows (minikube + Helm)

Needs: **minikube** (already on this PC), about 25 GB free disk and a virtualisation driver (VirtualBox, Hyper-V or Docker Desktop). Helm is installed automatically with winget if it is missing. Docker Desktop is not required: the image is built inside minikube.

## Where the data goes

When the project is not on `C:` (for example `G:\dev\aegis-firewall`), the script sets `MINIKUBE_HOME` to a folder next to it (`G:\dev\aegis-minikube`). minikube's VM disk, images and cache then stay off `C:`. Choose another place with `-MinikubeHome D:\somewhere`. In a new terminal, set the same variable before using minikube:

```powershell
$env:MINIKUBE_HOME = "G:\dev\aegis-minikube"
```

## One step

Double-click `deploy-windows.cmd` in the project folder, or in PowerShell:

```powershell
cd G:\dev\aegis-firewall
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\windows\deploy-minikube.ps1
```

The driver is chosen for you. When Hyper-V is active (as on most Windows 10/11 Pro machines), the script uses minikube's `hyperv` driver and reopens itself as administrator, which shows one Windows prompt. VirtualBox cannot boot 64-bit VMs while Hyper-V is on, and a cluster left from an earlier attempt with another driver is removed first. More memory: `-MemoryMB 6144`.

The script:

1. checks minikube, installs Helm if needed;
2. starts minikube with Calico (so the NetworkPolicy is really enforced);
3. builds three images inside minikube: the engine (Python), the control plane (Spring Boot; Maven runs its tests during the build) and the web console (React + Node.js);
4. creates the `aegis` namespace and the secrets: two tenant API keys, the console's JWT secret and the admin password, all saved in `.aegis-keys.txt`;
5. lints and installs the Helm chart (`values-single-node.yaml`: SQLite and H2 on persistent volumes);
6. runs the end-to-end checks (`scripts\windows\smoke-test.ps1`): the engine API, the console (login, CSRF, roles, audit), container hardening and network isolation;
7. opens the console in your browser and prints the sign-in details.

The first run downloads minikube's VM, the base images and the Maven and npm dependencies, so expect 10 to 25 minutes. Later runs take a few minutes. The Spring Boot tests run in CI; they are skipped in the minikube build because they crawl on a small VM (add `-RunJavaTests` to run them there).

## Use it

Double-click `open-app-windows.cmd`. It starts minikube if it is stopped, forwards the console to `http://localhost:3000`, opens the browser and prints `admin / <password>` (the password is `ADMIN_PASSWORD` in `.aegis-keys.txt`). The forward runs in a minimized window; close it to stop.

In the console: **Playground** runs a task; **Attack lab** plants a hidden instruction in an email or file and shows that the attacker gets nothing; **Approvals** releases held payments; **Runs** shows each decision and replays it against today's policy; **Users & audit** adds operators and viewers.

The engine API directly:

```powershell
kubectl -n aegis port-forward svc/aegis 8080:80      # or: minikube kubectl -- -n aegis port-forward svc/aegis 8080:80
curl.exe -H "x-api-key: <KEY_A from .aegis-keys.txt>" http://localhost:8080/v1/tools
```

## If something fails

| Symptom | Fix |
| --- | --- |
| `running scripts is disabled` | Use the `powershell -ExecutionPolicy Bypass -File ...` line above, or `deploy-windows.cmd` |
| `Not enough memory in the system to start the virtual machine` | The script sizes the VM to free RAM; if it still fails, close browsers, Ollama, games or other VMs and run again. Below 3 GB it skips Calico, so the two NetworkPolicy checks show SKIP |
| `PR_VBOX_HYPERV_64_BOOT` | Hyper-V is on: run the script again, it switches to the `hyperv` driver (or pass `-Driver hyperv` from an admin terminal) |
| Hyper-V: no network / "Default Switch" missing | In Hyper-V Manager, check "Default Switch" exists, or create an external virtual switch and pass `--hyperv-virtual-switch` to `minikube start` |
| minikube cannot start / other driver errors | Check virtualisation is enabled in the BIOS; `minikube delete`, then run again |
| `helm` not found right after install | Close and reopen the terminal, run the script again |
| image build cannot reach Docker Hub or PyPI | Check your internet or proxy; `minikube ssh -- curl -I https://pypi.org` |
| network-policy check fails | minikube was started earlier without Calico: `minikube delete`, then run the script again |

Send the full output (or the failing lines) back in the chat and we will fix it from there.

## Benchmark with a real model (Ollama)

Double-click `bench-live-windows.cmd`. It:

1. creates a Python environment at `G:\dev\aegis-venv` (using the `py` launcher, a Python 3.12+ on PATH, or Miniconda) and installs Aegis into it;
2. checks Ollama is running (starts it if it can), picks an installed model that answers well in JSON (qwen2.5, qwen3, llama3.1, llama3.2, mistral), or downloads `qwen2.5:3b` (about 2 GB);
3. runs the quick live benchmark and prints the table; results are saved in `results\live\`.

Options: `-Model llama3.1:8b`, `-Full` (all 156 cases, hours on CPU), or a hosted model: set `$env:ANTHROPIC_API_KEY` then `-Spec anthropic:claude-sonnet-5-5`. A local model and minikube compete for RAM: pause the cluster with `minikube stop` while benchmarking.

## Clean up

```powershell
helm uninstall aegis -n aegis      # the data volume is kept on purpose
minikube stop                      # or: minikube delete
```
