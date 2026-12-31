# Two images: the application with its holes, and the attack tools that run on Python. Versions are fixed, so that the same requests come out again.
FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS target
RUN apt-get update -qq && apt-get install -qqy --no-install-recommends php-cli >/dev/null && rm -rf /var/lib/apt/lists/* \
    && pip install -q --no-cache-dir --root-user-action=ignore pymysql==1.1.2 "psycopg[binary]==3.3.2" jinja2==3.1.6 lxml==6.0.2 \
    && useradd shop && mkdir -p /var/pages && install -d -o shop /records && echo '<h1>Our shop</h1>' > /var/pages/index.html
COPY target.py /
# Not root: bash then writes down what it runs in the form that target.py asks for.
USER shop
CMD ["python3", "-u", "/target.py"]

FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS tools
RUN apt-get update -qq && apt-get install -qqy --no-install-recommends git >/dev/null && rm -rf /var/lib/apt/lists/*
RUN fetch() { git init -q "/$1" && cd "/$1" && git fetch -q --depth 1 "https://github.com/$2" "$3" && git checkout -q FETCH_HEAD; } \
    && fetch sqlmap sqlmapproject/sqlmap ea8c6bdb63a3b2da1584f328836eb0d28116f7c4 \
    && fetch commix commixproject/commix fb90bfa44c64bd8ccf3bcb5262b15e68a8ff1422 \
    && fetch SSTImap vladko312/SSTImap 1c27fdb4a4cc7d55b66fc0e16937ee7de7047490 \
    && fetch templates projectdiscovery/nuclei-templates 7d56adf81c64cc2473d828efbbf728b926667db1 \
    && pip install -q --no-cache-dir --root-user-action=ignore -r /SSTImap/requirements.txt wapiti3==3.3.8

# Two public lists of attacks. Of the large one only the folder with the attacks.
FROM tools AS lists
RUN git init -q /SecLists && cd /SecLists && git remote add origin https://github.com/danielmiessler/SecLists && git sparse-checkout set Fuzzing \
    && git fetch -q --filter=blob:none --depth 1 origin f79c915b715cd42f08358999605e04fa0874dfe3 && git checkout -q FETCH_HEAD
RUN git init -q /PayloadsAllTheThings && cd /PayloadsAllTheThings \
    && git fetch -q --depth 1 https://github.com/swisskyrepo/PayloadsAllTheThings 312b98eca820b031c679500d85619321c10f7bf5 && git checkout -q FETCH_HEAD
COPY lists.py /

# The browser that decides which attacks on a page would have run.
FROM mcr.microsoft.com/playwright/python:v1.57.0-noble@sha256:3de745b23fc4b33fccbcb3f592ee52dd5c80ce79f19f839c825ce23364e403c1 AS pages
RUN pip install -q --no-cache-dir --break-system-packages --root-user-action=ignore playwright==1.57.0
