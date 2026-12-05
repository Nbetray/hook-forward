package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Nbetray/hook-forward/backend/internal/auth"
	"github.com/Nbetray/hook-forward/backend/internal/bootstrap"
	"github.com/Nbetray/hook-forward/backend/internal/config"
	httpserver "github.com/Nbetray/hook-forward/backend/internal/http"
	"github.com/Nbetray/hook-forward/backend/internal/mailer"
	"github.com/Nbetray/hook-forward/backend/internal/repository"
	"github.com/Nbetray/hook-forward/backend/internal/service"
	"github.com/Nbetray/hook-forward/backend/internal/verification"
	"github.com/Nbetray/hook-forward/backend/internal/ws"
	"github.com/Nbetray/hook-forward/backend/migrations"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	cfg := config.Load()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	db, err := repository.OpenPostgres(ctx, cfg.PostgresDSN)
	if err != nil {
		logger.Error("open postgres failed", "error", err)
		os.Exit(1)
	}
	defer db.Close()

	var migrateErr error
	if os.Getenv("APP_MIGRATIONS_DIR") != "" {
		migrateErr = repository.RunMigrations(ctx, db, cfg.MigrationsDir)
	} else {
		migrateErr = repository.RunMigrationsFS(ctx, db, migrations.FS)
	}
	if migrateErr != nil {
		logger.Error("run migrations failed", "error", migrateErr)
		os.Exit(1)
	}

	verifyStore := verification.NewStore(cfg.RedisAddr, cfg.RedisPassword, cfg.RedisDB)
	if err := verifyStore.Ping(ctx); err != nil {
		logger.Error("ping redis failed", "error", err)
		os.Exit(1)
	}

	users := repository.NewUserRepository(db)
	userAuthProviders := repository.NewUserAuthProviderRepository(db)
	clients := repository.NewClientRepository(db)
	messages := repository.NewMessageRepository(db)

	if err := bootstrap.EnsureAdmin(ctx, cfg, users); err != nil {
		logger.Error("ensure admin failed", "error", err)
		os.Exit(1)
	}

	tokenIssuer := auth.NewTokenIssuer(cfg.JWTSecret)
	realtimeHub := ws.NewHub()
	emailSender := mailer.NewSMTPSender(cfg)

	server := httpserver.NewServer(cfg, httpserver.ServerDependencies{
		Auth:        service.NewAuthService(users, userAuthProviders, cfg.JWTSecret, verifyStore, emailSender, cfg),
		Users:       service.NewUserService(users),
		Clients:     service.NewClientService(clients, cfg.PublicBaseURL, realtimeHub),
		Messages:    service.NewMessageService(messages, clients, realtimeHub),
		Tokens:      tokenIssuer,
		Realtime:    realtimeHub,
		MessageRepo: messages,
		Ready: func(checkCtx context.Context) error {
			c, cancel := context.WithTimeout(checkCtx, 3*time.Second)
			defer cancel()
			if err := db.Ping(c); err != nil {
				return err
			}
			return verifyStore.Ping(c)
		},
	})

	go func() {
		logger.Info("server listening", "addr", cfg.Addr)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("listen failed", "error", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()

	logger.Info("shutting down")
	realtimeHub.Shutdown()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		logger.Error("shutdown error", "error", err)
	}
}
