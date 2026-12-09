#!/bin/bash
#
# MSI DDSS 2021/2022 - Assignment 2
# The code and resources available in this repository are to be used in the scope of the DDSS course.
#
# Authors: Nuno Antunes <nmsa@dei.uc.pt>, João Antunes <jcfa@dei.uc.pt>
#
# Alterado: só para/remove os contentores deste projeto (não os outros) e usa "docker compose" (v2).
#

cd "$(dirname "$0")"

#Criar uma secret key para o flask. Random everytime
export FLASK_SECRET_KEY="$(openssl rand -hex 32)"

# Stop and remove only this project's containers
docker compose -f docker-compose-python-psql.yml down

mkdir -p python/app/logs

# add  -d  to the command below if you want the containers running in background without logs
docker compose -f docker-compose-python-psql.yml up --build
