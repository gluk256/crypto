package main

import (
	"container/list"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/gluk256/crypto/algo/primitives"
	"github.com/gluk256/crypto/cmd/common"
	"github.com/gluk256/crypto/crutils"
	"github.com/gluk256/crypto/terminal"
)

const NumItems = 64

type Content struct {
	key     []byte
	pad     []byte
	src     []byte     // the original data src, represents the file with encrpted/decrypted raw data
	console *list.List // represents the visual output, originally derived from src
	changed bool
}

var (
	lastOpenedFile string
	items          [NumItems]Content
	cur            int
	face           int
	steg           int
)

func initialize() {
	steg = 1
	for i := range NumItems {
		items[i].console = list.New()
	}
}

func cleanup() {
	deleteAll()
	crutils.ProveDataDestruction()
}

func deleteAll() {
	for i := range NumItems {
		deleteContent(i)
	}
}

func deleteLine(i int, e *list.Element) {
	crutils.AnnihilateData(e.Value.([]byte))
	items[i].console.Remove(e)
	items[i].changed = true
}

func deleteContent(i int) {
	crutils.AnnihilateData(items[cur].key)
	crutils.AnnihilateData(items[cur].src)
	crutils.AnnihilateData(items[cur].pad)

	if items[i].console != nil {
		for x := items[i].console.Front(); x != nil; x = items[i].console.Front() {
			deleteLine(i, x)
		}
	}

	items[cur].src = nil
	items[cur].key = nil
	items[cur].pad = nil
	items[cur].changed = false
	items[i].console = list.New()
}

func checkQuit() bool {
	if items[cur].changed {
		return common.Confirm("The file is not saved. Do you really want to quit and lose the changes?")
	}
	return true
}

func reset(all bool) {
	if all {
		deleteAll()
	} else {
		deleteContent(cur)
	}
}

func ls() {
	files, err := os.ReadDir("./")
	if err != nil {
		fmt.Printf(">>> Error: %s\n", err)
	}
	for _, f := range files {
		fmt.Printf("[%s] ", f.Name())
	}
	fmt.Println()
}

func getKey(index int, cryptic bool, checkExisting bool) (res []byte, err error) {
	if len(items[index].key) > 0 {
		if checkExisting {
			if common.Confirm("Do you want to use existing key?") {
				return items[index].key, nil
			}
		}
	}

	flag := "p"
	if cryptic {
		flag = "s"
	}

	res, err = common.GetPassword(flag)
	if err == nil {
		crutils.AnnihilateData(items[index].key)
		items[index].key = res
	}
	return res, err
}

func getFileName() string {
	fmt.Print("Enter file name: ")
	f := terminal.PlainTextInput()
	if f == nil {
		return string("")
	}
	return string(f)
}

func content2raw(index int) []byte {
	total := getConsoleSizeInBytes(index) + 64 // allow some extra space for data (e.g. newlines) which later will be deleted
	if total < 2 {
		fmt.Println(">>> Error: no content")
		return nil
	}

	capacity := primitives.FindNextPowerOfTwo(total) * 2 // in order to prevent reallocation
	if capacity < 256 {
		capacity = 256
	}

	i := 0
	b := make([]byte, total, capacity)

	for x := items[index].console.Front(); x != nil; x = x.Next() {
		s, _ := x.Value.([]byte)
		copy(b[i:], s)
		i += len(s)
		b[i] = newline
		i++
	}

	return b[:total-1] // remove the last newline
}

func main() {
	if len(os.Args) > 1 {
		if !strings.Contains(os.Args[1], "h") {
			fmt.Println("ERROR: not enough args")
		}
		help()
		return
	}

	initialize()
	defer cleanup()

	if len(os.Args) > 2 {
		LoadAndDecrypt()
	}

	run()
}

func LoadAndDecrypt() {
	if FileLoad(os.Args[1:], false) {
		flags := os.Args[1]
		secure := !strings.Contains(flags, "p")
		mute := strings.Contains(flags, "D")
		contentDecrypt(secure, mute)
	}
}

func run() {
	var prev string
	for {
		fmt.Print("Enter command: ")
		s := terminal.PlainTextInput()
		if s != nil {
			cmd := string(s)
			if cmd == "q" {
				if checkQuit() {
					return
				}
			} else {
				prev = processCommand(cmd, prev)
			}
		}
	}
}

func FileLoad(args []string, show bool) bool {
	deleteContent(cur)

	var filename string
	if len(args) >= 2 {
		filename = args[1]
	} else {
		filename = getFileName()
		if len(filename) == 0 {
			fmt.Println(">>> Error: filename is missing")
			return false
		}
	}

	b, err := os.ReadFile(filename)
	if err != nil {
		fmt.Printf(">>> Error: %s \n", err)
		return false
	}
	lastOpenedFile = filename

	items[cur].src = b
	if show {
		deriveConsoleFromSrc()
		cat()
	}
	return true
}

func saveData(data []byte) {
	if len(data) == 0 {
		fmt.Println(">>> Error: content is not found")
		return
	}

	var filename string
	if len(lastOpenedFile) > 0 && common.Confirm("Do you want to use existing filename ["+lastOpenedFile+"]?") {
		filename = lastOpenedFile
	} else {
		filename = getFileName()
	}

	if len(filename) == 0 {
		fmt.Println(">>> Error: filename is empty")
		return
	}

	err := os.WriteFile(filename, data, 0666)
	if err != nil {
		fmt.Printf(">>> Error: %s \n", err)
	} else {
		items[cur].changed = false
	}
}

func FileSaveUnencrypted() {
	if common.Confirm("Do you really want to save plain text?") {
		b := content2raw(cur)
		if b != nil {
			saveData(b)
			crutils.AnnihilateData(b)
		}
	}
}

func FileSave(secure bool) {
	b := content2raw(cur)
	if len(b) == 0 {
		fmt.Println(">>> Error: empty content")
		return
	}

	x, err := encryptData(secure, b)
	if err == nil {
		saveData(x)
		crutils.AnnihilateData(x)
		crutils.AnnihilateData(b)
	}
}

func processNextLevel(level int, encryptedSteg []byte, secure bool) []byte {
	moveToLevel(level)
	faceContent := content2raw(cur)
	if faceContent == nil {
		fmt.Printf(">>> Error at level %d: content does not exist", cur)
		return nil
	}
	defer crutils.AnnihilateData(faceContent)

	fmt.Printf("Level %d encryption: ", cur)
	key, err := getKey(cur, secure, true)
	if err != nil {
		fmt.Printf(">>> Error:%s", err.Error())
		return nil
	}
	if len(key) == 0 {
		fmt.Println(">>> Error: wrong key")
		return nil
	}

	res, err := crutils.EncryptSteg(key, faceContent, encryptedSteg)
	if err != nil {
		fmt.Printf(">>> Error encrypting cur: %s\n", err)
		return nil
	}
	if level == 0 {
		return res
	}
	return processNextLevel(level-1, res, secure)
}

func checkRecursiveSizeCompatibility(arr []int) bool {
	for i, v := range arr {
		if i > 0 {
			maxStegSize := getMaxStegSize(arr[i-1])
			if v > maxStegSize {
				fmt.Printf(">>> The size of level %d is incompatible with lower level size \n", i)
				fmt.Printf(">>> lower = %d, cur = %d, allowed = %d \n", arr[i-1], v, maxStegSize)
				return false
			}
		}
	}
	return true
}

func findHighestLevelOfRecursiveEncryption() int {
	var sizes [NumItems]int
	upper := -1
	for i := 0; i < NumItems; i++ {
		sz := getConsoleSizeInBytes(i)
		if sz > 1 {
			upper = i
			sizes[i] = sz
		} else {
			break
		}
	}
	if upper > 0 {
		if !checkRecursiveSizeCompatibility(sizes[:upper]) {
			return -1
		}
	}
	fmt.Printf(">>> detected %d levels of proper-sized content \n", upper+1)
	return upper
}

func FileSaveAllRecursively(secure bool) {
	upper := findHighestLevelOfRecursiveEncryption()
	if upper < 1 {
		fmt.Println(">>> Error: recursive encryption is impossible")
		return
	}

	res := processNextLevel(upper, nil, secure)
	if res != nil {
		saveData(res)
		crutils.AnnihilateData(res)
	}
}

func FileSaveSteg(secureFace bool, secureSteg bool) {
	faceContent := content2raw(face)
	stegContent := content2raw(steg)
	defer crutils.AnnihilateData(faceContent)
	defer crutils.AnnihilateData(stegContent)

	if faceContent == nil {
		fmt.Println(">>> Error: face content does not exist")
		return
	} else if stegContent == nil {
		fmt.Println(">>> Error: steganographic content does not exist")
		return
	}

	maxStegSize := getMaxStegSize(len(faceContent))
	if maxStegSize < crutils.MinDataSize-crutils.MarkSize {
		fmt.Println(">>> Error: face is too small, can not accomodate any steg")
		fmt.Printf(">>> FaceSize = %d, StegSize = %d, MaxStegSize = %d, MinDataSize = %d \n",
			len(faceContent), len(stegContent), maxStegSize, crutils.MinDataSize-crutils.MarkSize)
		return
	} else if len(stegContent) > maxStegSize {
		fmt.Println(">>> Error: face size is too small in comparison with steganographic content")
		fmt.Printf(">>> FaceSize = %d, StegSize = %d, AllowedStegSize = %d \n", len(faceContent), len(stegContent), maxStegSize)
		return
	}

	fmt.Print("steganographic content encryption: ")
	keySteg, err := getKey(steg, secureSteg, true)
	if err != nil {
		fmt.Printf(">>> Error:%s", err.Error())
		return
	}
	if len(keySteg) == 0 {
		fmt.Println(">>> Error: wrong key")
		return
	}

	fmt.Print("face content encryption: ")
	keyFace, err := getKey(face, secureFace, true)
	if err != nil {
		fmt.Printf(">>> Error:%s", err.Error())
		return
	}
	if len(keyFace) == 0 {
		crutils.AnnihilateData(keySteg)
		fmt.Println(">>> Error: wrong key")
		return
	}

	encryptedSteg, err := crutils.Encrypt(keySteg, stegContent)
	if err != nil {
		fmt.Printf(">>> Error encrypting steg: %s\n", err)
		return
	}

	res, err := crutils.EncryptSteg(keyFace, faceContent, encryptedSteg)
	if err != nil {
		fmt.Printf(">>> Error encrypting cur: %s\n", err)
		return
	}

	if res != nil {
		saveData(res)
		crutils.AnnihilateData(res)
	}
}

func encryptData(secure bool, d []byte) ([]byte, error) {
	key, err := getKey(face, secure, true)
	if err != nil {
		fmt.Printf(">>> Error: %s \n", err.Error())
		return nil, err
	}
	if len(key) == 0 {
		fmt.Println(">>> Error: empty key")
		return nil, errors.New("empty key")
	}
	res, err := crutils.Encrypt(key, d)
	if err != nil {
		fmt.Printf(">>> Error: %s\n", err)
	}
	return res, err
}

func contentDecrypt(secure bool, mute bool) bool {
	content := make([]byte, len(items[cur].src))
	copy(content, items[cur].src)

	key, err := getKey(face, secure, true)
	if err != nil {
		fmt.Printf(">>> Error: %s \n", err.Error())
		return false
	}
	if len(key) == 0 {
		fmt.Println(">>> Error: wrong key")
		return false
	}

	b, s, err := crutils.Decrypt(key, content)
	if err != nil {
		fmt.Printf(">>> Error: %s\n", err)
		return false
	}

	items[cur].src = b
	items[cur].pad = s
	deriveConsoleFromSrc()
	if !mute {
		cat()
	}
	return true
}

func stegDecrypt(secure bool, mute bool) bool {
	stegContent := make([]byte, len(items[face].pad))
	copy(stegContent, items[face].pad)

	key, err := getKey(steg, secure, false)
	if err != nil {
		fmt.Printf(">>> Error: %s \n", err.Error())
		return false
	}
	if len(key) == 0 {
		fmt.Println(">>> Error: wrong key")
		return false
	}

	b, ss2, err := crutils.DecryptStegContentOfUnknownSize(key, stegContent)
	if err != nil {
		fmt.Printf(">>> Error: %s\n", err)
		return false
	}

	items[steg].src = b
	items[steg].pad = ss2
	cur = steg
	deriveConsoleFromSrc()
	if !mute {
		cat()
	}
	return true
}

func recursiveDecrypt(secure bool) {
	if steg >= NumItems-1 {
		fmt.Println(">>> Error: step up impossible")
		return
	}

	stegContent := make([]byte, len(items[cur].pad))
	copy(stegContent, items[cur].pad)

	next := cur + 1
	key, err := getKey(next, secure, false)
	if err != nil {
		fmt.Printf(">>> Error: %s \n", err.Error())
		return
	}
	if len(key) == 0 {
		fmt.Println(">>> Error: wrong key")
		return
	}

	b, ss2, err := crutils.DecryptStegContentOfUnknownSize(key, stegContent)
	if err != nil {
		fmt.Printf(">>> Error: %s\n", err)
		return
	}

	items[next].src = b
	items[next].pad = ss2
	moveToLevel(next)
	return
}

func LevelMove(arg []string) {
	if len(arg) < 2 {
		fmt.Printf(">>> Error: two params expected, got %d \n", len(arg))
	} else {
		lvl, ok := a2i(arg[1], 0, NumItems)
		if ok {
			moveToLevel(lvl)
		}
	}
}

func moveToLevel(i int) {
	draw := (cur != i)
	if i < (NumItems-1) && i >= 0 {
		cur = i
		face = i
		steg = i + 1
		if draw {
			cat()
		}
	} else {
		fmt.Printf(">>> Error: moving to level %d is impossible \n", i)
	}
}
