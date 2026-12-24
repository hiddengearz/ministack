FROM public.ecr.aws/lambda/nodejs:22
COPY rt.mjs /var/task/rt.mjs
ENTRYPOINT ["/var/lang/bin/node", "/var/task/rt.mjs"]
