FROM mcr.microsoft.com/dotnet/sdk:6.0 AS build
WORKDIR /src

COPY DataProtectionCTF.csproj ./
RUN dotnet restore DataProtectionCTF.csproj

COPY . .
RUN dotnet publish DataProtectionCTF.csproj -c Release -o /app/publish --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:6.0 AS runtime
WORKDIR /app

RUN addgroup --system ctf && adduser --system --ingroup ctf --home /app ctf

COPY --from=build /app/publish .
RUN mkdir -p /app/dp-keys && chown -R ctf:ctf /app

USER ctf

ENV ASPNETCORE_URLS=http://0.0.0.0:8080
ENV ASPNETCORE_ENVIRONMENT=Production
ENV DP_KEYS_PATH=/app/dp-keys
ENV CTF_FLAG_PATH=/app/flag.txt

EXPOSE 8080
ENTRYPOINT ["dotnet", "DataProtectionCTF.dll"]
