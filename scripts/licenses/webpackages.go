package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// bundle is what scripts/licenses/bundle.mjs writes: the files of the build, with their SHA-256, and the
// modules that they were made from, relative to web/.
type bundle struct {
	Files   map[string]string `json:"files"`
	Modules []string          `json:"modules"`
}

// readBundle reads the list, and makes sure that it is the one of the files in web/dist, which the binary
// embeds.
func readBundle(name, root string) (*bundle, error) {
	data, err := readFile(name)
	if err != nil {
		return nil, err
	}
	var b bundle
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if len(b.Files) == 0 || len(b.Modules) == 0 {
		return nil, fmt.Errorf("%s has no files or no modules: scripts/licenses/bundle.mjs did not see the build of the interface", name)
	}
	dist := filepath.Join(root, "web", "dist")
	seen := 0
	err = filepath.WalkDir(dist, func(file string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dist, file)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		want, built := b.Files[rel]
		other := filepath.Join(root, "web", "public", filepath.FromSlash(rel))
		if built {
			seen++
		} else if _, err := os.Stat(other); err != nil {
			return fmt.Errorf("web/dist/%s is not in the build of the interface: run npm run build in web/", rel)
		}
		content, err := readFile(file)
		if err != nil {
			return err
		}
		if !built {
			source, err := readFile(other)
			if err != nil {
				return err
			}
			want = sum(string(source))
			b.Modules = append(b.Modules, "public/"+rel)
		}
		if sum(string(content)) != want {
			return fmt.Errorf("web/dist/%s is from another build of the interface: run npm run build in web/", rel)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if seen != len(b.Files) {
		return nil, errors.New("web/dist has not every file of the build of the interface: run npm run build in web/")
	}
	slices.Sort(b.Modules)
	return &b, nil
}

// addWeb collects the npm packages of the interface.
func (c *collector) addWeb(b *bundle) {
	web := filepath.Join(c.root, "web")
	for _, id := range b.Modules {
		virtual := strings.HasPrefix(id, "\x00")
		file, _, _ := strings.Cut(strings.TrimPrefix(id, "\x00"), "?")
		if virtual {
			// Code that a tool of the build puts in, such as \0vite/modulepreload-polyfill.js, has the name
			// of the tool first.
			if rel, err := filepath.Rel(web, filepath.FromSlash(file)); filepath.IsAbs(file) && err == nil {
				file = filepath.ToSlash(rel)
			} else {
				c.addTool(web, id, file)
				continue
			}
		}
		if i := strings.LastIndex("/"+file, "/node_modules/"); i >= 0 {
			top := path.Join(file[:max(i-1, 0)], "node_modules", npmName(file[i+len("node_modules/"):]))
			if part := c.npm(web, top, id); part != nil {
				c.addSource(part, filepath.Join(web, filepath.FromSlash(file)), strings.TrimPrefix(file, top+"/"))
			}
			continue
		}
		rel := path.Join("web", file)
		switch {
		case strings.HasPrefix(file, "../") || filepath.IsAbs(file) || strings.Contains(file, ":"):
			c.problem("the web interface: the module %q is not in web/ nor in a package, so its license cannot be found", id)
		case strings.HasPrefix(file, "src/") && slices.Contains([]string{".ts", ".tsx", ".css"}, path.Ext(file)), file == "index.html":
			c.addOwnSource(filepath.Join(c.root, filepath.FromSlash(rel)), rel)
		default:
			c.addData(rel)
		}
	}
}

// npmName is the name of the package in a path below node_modules.
func npmName(file string) string {
	elements := strings.SplitN(file, "/", 3)
	if strings.HasPrefix(file, "@") && len(elements) > 1 {
		return elements[0] + "/" + elements[1]
	}
	return elements[0]
}

func (c *collector) addTool(web, id, file string) {
	name := npmName(file)
	if name == "" || name == "." || name == ".." || strings.Contains(name, "..") {
		c.problem("the web interface: the module %q is code of a tool, and no package has that name", id)
		return
	}
	top := path.Join("node_modules", name)
	if _, err := readFile(filepath.Join(web, filepath.FromSlash(top), "package.json")); err != nil {
		c.problem("the web interface: the module %q is code of a tool, and no package has that name", id)
		return
	}
	c.npm(web, top, id)
}

// npm is the component of the package in the folder top of web/.
func (c *collector) npm(web, top, id string) *component {
	dir := filepath.Join(web, filepath.FromSlash(top))
	data, err := readFile(filepath.Join(dir, "package.json"))
	if err != nil {
		c.problem("the web interface: the module %q: %v", id, err)
		return nil
	}
	var pkg struct {
		Name     string          `json:"name"`
		Version  string          `json:"version"`
		License  json.RawMessage `json:"license"`
		Licenses json.RawMessage `json:"licenses"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil || pkg.Name == "" || pkg.Version == "" {
		c.problem("the web interface: web/%s/package.json has no name and version that can be read", top)
		return nil
	}
	name := pkg.Name + " (npm)"
	if old := c.components[name]; old != nil && old.version != pkg.Version {
		name = pkg.Name + " " + pkg.Version + " (npm)" // Two versions of one package.
	}
	if c.components[name] != nil {
		return c.components[name]
	}
	part := c.component(name, pkg.Version, "npm package")
	if err := json.Unmarshal(pkg.License, &part.declared); err != nil || part.declared == "" {
		c.problem("%s: its package.json names no license", name)
	} else {
		c.accept(part, "package.json", identifiers(part.declared))
	}
	c.addFiles(part, dir, "")
	return part
}
