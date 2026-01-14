# Hytale Starter
A Go application to handle authorization & restart in case of crashing

---
### HYTALE HOSTING IN RUSSIA
https://koara.games/

---
## Running Hytale
1. Use official downloader tool to download server package:\
   https://downloader.hytale.com/hytale-downloader.zip
2. Place `hytale-starter` from Releases to Server/ directory (where the file `HytaleServer.jar` is located)
3. Run `chmod +x hytale-starter`
4. Run `./hytale-starter` first time. It will generate configuration files and ask for authorization. Please follow the instruction.
You must own at least one copy of the game.
5. You can shut down the server by pressing Ctrl+C anytime

## Configuration
Hytale Starter uses two configuration files:
* `startup.json` - main configuration file
* `.hytale-auth.json` - current session storage

You are supposed to edit only `startup.json`

```json
{
   "jvm_arguments": "",
   "game_arguments": "",
   "proxy": {
      "url": "",
      "username": "",
      "password": ""
   }
}
```

* `jvm_arguments` - this is arguments like `-Xmx` you pass to java.
* `game_arguments` - this is game arguments you can configure. Documentation available [here](https://support.hytale.com/hc/en-us/articles/45326769420827-Hytale-Server-Manual).
* `proxy` is optional, you can omit it if you don't need to use proxy. Proxy is used only for authorization.
* `proxy.url` is http proxy url in `http://address:port` style or `http://username:password@address:port` style.
* `proxy.username` - you can set username if you skipped it in `proxy.url` param
* `proxy.password` - you can set password if you skipped it in `proxy.url` param

Proxy settings can also be passed using `HTTP_PROXY` and `HTTPS_PROXY` environment variables.