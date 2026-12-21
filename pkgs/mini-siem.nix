{ pkgs, backendSrc, frontendSrc }:
let
  py = pkgs.python3Packages;

  # Not in nixpkgs. Versions and hashes are the ones in the frontend's uv.lock.
  flask-htmx = py.buildPythonPackage rec {
    pname = "flask-htmx";
    version = "0.3.2";
    pyproject = true;
    src = pkgs.fetchPypi {
      pname = "flask_htmx";
      inherit version;
      hash = "sha256-je93uykjaf93UT/3t20nsG+D4djCEWW2cUwGwcwrknU=";
    };
    build-system = [ py.poetry-core ];
    dependencies = [ py.flask ];
    # Its metadata uses a version syntax ("||") that the runtime-deps check cannot parse.
    dontCheckRuntimeDeps = true;
    doCheck = false;
  };

  flask-debugtoolbar = py.buildPythonPackage rec {
    pname = "flask-debugtoolbar";
    version = "0.15.1";
    pyproject = true;
    src = pkgs.fetchPypi {
      pname = "flask_debugtoolbar";
      inherit version;
      hash = "sha256-jHZmbxVTZBVn2o2Rx0/pLKoHLPwBQpVkql4QneELGAY=";
    };
    build-system = [ py.setuptools py.wheel ];
    dependencies = with py; [ blinker flask itsdangerous markupsafe packaging werkzeug ];
    doCheck = false;
  };
in
rec {
  backend = py.buildPythonApplication {
    pname = "mini-siem";
    version = "0.1.0";
    pyproject = true;
    src = backendSrc;
    build-system = [ py.hatchling ];
    # fastapi[standard] pulls in extras the server does not need; uvicorn is enough.
    dependencies = with py; [ fastapi sqlmodel lark requests uvicorn ];
    dontCheckRuntimeDeps = true;
    doCheck = false;
    pythonImportsCheck = [ "mini_siem" ];
  };

  # Flask's own server is a development server and binds to loopback, so the
  # frontend runs under waitress (waitress-serve is in frontendEnv).
  frontend = py.buildPythonPackage {
    pname = "mini-siem-frontend";
    version = "0.1.0";
    pyproject = true;
    src = frontendSrc;
    build-system = [ py.hatchling ];
    dependencies = [ py.babel flask-debugtoolbar flask-htmx py.flask py.requests ];
    dontCheckRuntimeDeps = true;
    doCheck = false;
    pythonImportsCheck = [ "mini_siem_frontend" ];
  };

  frontendEnv = pkgs.python3.withPackages (_: [ frontend py.waitress ]);
}
