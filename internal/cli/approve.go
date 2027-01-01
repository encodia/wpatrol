package cli

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/encodia/wpatrol/internal/admins"
	"github.com/encodia/wpatrol/internal/checks"
	"github.com/encodia/wpatrol/internal/dbscan"
	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
)

// approveHint ends the messages of changes waiting for approval.
const approveHint = " (approve with: wpatrol approve "

// pendingSite is what waits for approval on one site.
type pendingSite struct {
	site discovery.Site
	key  string
	// lines describe the changes, already formatted.
	lines []string
	errs  []string

	admins     *admins.Snapshot // set when the administrators are to be recorded
	urls       map[string]string
	cron       []string // set when the scheduled hooks are to be recorded
	integrity  bool
	adminsNew  bool // first record, nothing to show
	urlsNew    bool
	hasChanges bool
}

func newApproveCmd() *cobra.Command {
	var flags discoveryFlags
	var all, yes bool
	cmd := &cobra.Command{
		Use:   "approve [site...]",
		Short: "Approve the changes reported on sites as legitimate",
		Long: "Show what waits for approval on the named sites (or on every site with --all):\n" +
			"changes to the administrators, to the site addresses (siteurl, home), new scheduled\n" +
			"events handled by mu-plugins or drop-ins, and changes to the files of plugins and\n" +
			"themes that wordpress.org cannot verify. After confirmation\n" +
			"the current state becomes the reference, and the next scans no longer report\n" +
			"these changes.",
		Example: "  wpatrol approve shop\n  wpatrol approve --all\n  wpatrol approve shop blog --yes",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 && !all {
				return errors.New("name the sites to approve, or use --all")
			}
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}
			res, err := flags.find(cmd, cfg)
			if err != nil {
				return err
			}
			sites, err := selectSites(res.Sites, args, all)
			if err != nil {
				return err
			}
			adminStore, err := admins.OpenStore(cfg.StateDir)
			if err != nil {
				return err
			}
			urlStore, err := dbscan.OpenURLStore(cfg.StateDir)
			if err != nil {
				return err
			}
			cronStore, err := dbscan.OpenCronStore(cfg.StateDir)
			if err != nil {
				return err
			}
			env := checks.NewEnv()
			env.StateDir = cfg.StateDir
			integrity := checks.NewPluginIntegrity(env)
			ctx := cmd.Context()
			out, _ := styles(cmd)
			w := cmd.OutOrStdout()

			var todo []*pendingSite
			for _, s := range sites {
				p := &pendingSite{site: s, key: admins.Key(s)}
				// Administrators.
				if snap, err := checks.ReadAdmins(ctx, s); err != nil {
					p.errs = append(p.errs, "administrators: "+err.Error())
				} else if rec, ok := adminStore.Get(p.key); !ok {
					p.admins, p.adminsNew = &snap, true
				} else if changes := admins.Diff(rec.Approved, snap); len(changes) > 0 {
					p.admins = &snap
					for _, c := range changes {
						p.lines = append(p.lines, fmt.Sprintf("  %s %s", out.severity(c.Severity), c.Message))
					}
				}
				// Site addresses.
				if urls, err := checks.SiteURLs(ctx, s); err != nil {
					p.errs = append(p.errs, "site addresses: "+err.Error())
				} else if rec, ok := urlStore.Get(p.key); !ok {
					p.urls, p.urlsNew = urls, true
				} else if changes := checks.URLChanges(rec.URLs, urls, nil); len(changes) > 0 {
					p.urls = urls
					for _, c := range changes {
						p.lines = append(p.lines, "  "+out.severity(findings.High)+" "+c.Message)
					}
				}
				// Scheduled events.
				rec, known := cronStore.Get(p.key)
				var approved []string
				if known {
					approved = append([]string{}, rec.Hooks...)
				}
				if hooks, fs, err := checks.ReviewCron(ctx, s, approved); err != nil {
					p.errs = append(p.errs, "scheduled events: "+err.Error())
				} else {
					var pending bool
					for _, f := range fs {
						if msg, _, ok := strings.Cut(f.Message, approveHint); ok {
							pending = true
							p.lines = append(p.lines, fmt.Sprintf("  %s %s", out.severity(f.Severity), msg))
						}
					}
					if !known || pending {
						p.cron = hooks
					}
				}
				// Plugin and theme files.
				fs, err := integrity.Run(ctx, s)
				if err != nil {
					p.errs = append(p.errs, "plugins and themes: "+err.Error())
				}
				for _, f := range fs {
					if msg, _, ok := strings.Cut(f.Message, approveHint); ok {
						p.integrity = true
						p.lines = append(p.lines, fmt.Sprintf("  %s %s\n      %s", out.severity(f.Severity), msg, out.dim(f.Path)))
					}
				}
				p.hasChanges = len(p.lines) > 0
				if p.hasChanges || len(p.errs) > 0 {
					fmt.Fprintf(w, "%s%s  %s\n", out.emoji("📁"), out.bold(s.Name), out.dim(s.WebRoot))
					for _, e := range p.errs {
						fmt.Fprintln(w, "  "+out.warn(e))
					}
					if p.hasChanges {
						fmt.Fprintln(w, strings.Join(p.lines, "\n"))
					}
				}
				if p.hasChanges || p.adminsNew || p.urlsNew || p.cron != nil {
					todo = append(todo, p)
				}
			}
			changed := 0
			for _, p := range todo {
				if p.hasChanges {
					changed++
				}
			}
			if changed == 0 {
				// First records only: taken silently, like a scan would.
				for _, p := range todo {
					apply(p, adminStore, urlStore, cronStore)
				}
				adminStore.Save()
				urlStore.Save()
				cronStore.Save()
				fmt.Fprintln(w, out.success("Nothing to approve."))
				return nil
			}
			if !yes {
				ok, err := confirm(cmd, fmt.Sprintf("\nApprove these changes on %d site(s)? [y/N] ", changed))
				if err != nil {
					return err
				}
				if !ok {
					fmt.Fprintln(w, "Nothing changed.")
					return nil
				}
			}
			for _, p := range todo {
				apply(p, adminStore, urlStore, cronStore)
				if p.integrity {
					if _, err := integrity.Approve(ctx, p.site); err != nil {
						return fmt.Errorf("%s: %w", p.site.Name, err)
					}
				}
			}
			if err := adminStore.Save(); err != nil {
				return err
			}
			if err := urlStore.Save(); err != nil {
				return err
			}
			if err := cronStore.Save(); err != nil {
				return err
			}
			fmt.Fprintln(w, out.success(fmt.Sprintf("Approved on %d site(s): the next scans no longer report these changes.", changed)))
			return nil
		},
	}
	flags.register(cmd)
	cmd.Flags().MarkHidden("json")
	cmd.Flags().BoolVar(&all, "all", false, "approve on every site of this server")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}

func apply(p *pendingSite, a *admins.Store, u *dbscan.URLStore, c *dbscan.CronStore) {
	now := time.Now()
	if p.admins != nil {
		a.Set(p.key, admins.Record{Approved: *p.admins, ApprovedAt: now, Initial: p.adminsNew})
	}
	if p.urls != nil {
		u.Set(p.key, dbscan.URLRecord{URLs: p.urls, ApprovedAt: now})
	}
	if p.cron != nil {
		c.Set(p.key, dbscan.CronRecord{Hooks: p.cron, ApprovedAt: now})
	}
}
