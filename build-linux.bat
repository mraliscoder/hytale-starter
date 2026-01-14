@echo off
set GOOS=linux
set GOARCH=amd64
go build -o hytale-starter
echo Build complete: hytale-starter
