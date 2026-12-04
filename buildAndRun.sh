#!/bin/sh

cd $(dirname $0)
docker compose stop
docker compose up --build --detach
