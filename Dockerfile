
# ============================================================
# Build stage
# ============================================================
FROM mcr.microsoft.com/dotnet/sdk:6.0 AS build

WORKDIR /src

COPY DataProtectionCTF.csproj ./
RUN dotnet restore DataProtectionCTF.csproj

COPY . .

RUN dotnet publish DataProtectionCTF.csproj \
    -c Release \
    -o /app/publish \
    --no-restore

# ============================================================
# Runtime stage
# ============================================================
FROM mcr.microsoft.com/dotnet/aspnet:6.0 AS runtime

WORKDIR /app

# Create a dedicated non-root user with deterministic IDs
RUN addgroup --system --gid 10001 ctf && \
    adduser --system \
        --uid 10001 \
        --ingroup ctf \
        --home /app \
        --no-create-home \
        ctf

# Copy published application
COPY --from=build /app/publish .

# Initialise the Data Protection key directory
RUN mkdir -p /app/dp-keys && \
    touch /app/dp-keys/.keep && \
    chown -R ctf:ctf /app && \
    chmod 0700 /app/dp-keys

# Application configuration
ENV ASPNETCORE_URLS=http://127.0.0.1:8080
ENV ASPNETCORE_ENVIRONMENT=Production
ENV DP_KEYS_PATH=/app/dp-keys
ENV CTF_FLAG_PATH=/app/flag.txt

# Run as an unprivileged user
USER ctf

EXPOSE 8080

ENTRYPOINT ["dotnet", "DataProtectionCTF.dll"]
