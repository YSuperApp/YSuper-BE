FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY global.json YSuper-BE.csproj packages.lock.json ./
RUN dotnet restore YSuper-BE.csproj --locked-mode
COPY . .
RUN dotnet publish YSuper-BE.csproj --configuration Release --no-restore --output /app/publish /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app
COPY --from=build /app/publish ./
ENV ASPNETCORE_ENVIRONMENT=Production
EXPOSE 8080
USER $APP_UID
ENTRYPOINT ["/bin/sh", "-c", "exec dotnet YSuper-BE.dll --urls http://0.0.0.0:${PORT:-8080}"]
